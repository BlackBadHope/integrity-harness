"""Fail-closed Public Release OPSEC & PII Gate (Python 3.10+ stdlib only, zero 3P deps).

Scans 100% of tracked/text files in any target repository or export directory
(including scripts/, tests/, data/, schemas/, README.md, LICENSE*, .github/,
CITATION.cff, pyproject.toml -- NEVER skipping scripts/ or tests/) to prevent
private operator OPSEC literals, credentials, PII, or embedded private denylists
from leaking into public repositories or dataset exports.

Zero-Echo Invariant:
  Matched private literals, raw line snippets, and denylist contents are NEVER
  printed to stdout, stderr, JSON output, or exception messages. Every finding
  reports only rule_id, category, severity, file, line, col, match_sha256_8,
  match_len, and a generic detail string.

Exit codes:
  0 = PASS (0 findings, valid config)
  1 = LEAK_BLOCKED (>= 1 OPSEC / PII / embedded-denylist finding)
  2 = CONFIG_MISSING_FAIL_CLOSED (missing/corrupt denylist in strict mode,
      invalid target, git discovery error, or unreachable --live-ner)
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "public-opsec-gate.report.v1"
DEFAULT_DENYLIST_PATH = Path(os.environ.get("OPSEC_DENYLIST_PATH", ""))
ENV_DENYLIST_PATH = "AGENTOPS_PRIVATE_DENYLIST_PATH"
DEFAULT_NER_URL = "http://127.0.0.1:18921"

_NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
_LARGE_FILE_STREAM_THRESHOLD = 2 * 1024 * 1024  # 2 MiB

_SKIP_WALK_DIRS = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
})

_ZERO_WIDTH_RE = re.compile(
    r"[\x00\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0"
    r"\ufe00-\ufe0f\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)
_TEXT_EXTS_NEVER_BINARY = frozenset({
    ".py", ".pyi", ".md", ".txt", ".json", ".jsonl", ".ndjson", ".yaml", ".yml",
    ".toml", ".cff", ".csv", ".tsv", ".ini", ".cfg", ".sh", ".ps1", ".bat", ".cmd",
    ".rst", ".xml", ".html", ".css", ".js", ".ts", ".jsx", ".tsx", ".sql",
    ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cc", ".java", ".kt", ".rb", ".php",
    ".swift", ".scala", ".tf", ".tfvars", ".hcl", ".env", ".properties", ".conf",
    ".dockerfile", ".graphql", ".proto", ".vue", ".svelte", ".scss", ".less",
    ".tex", ".bib", ".gitignore", ".gitattributes", ".dockerignore", ".editorconfig",
})
_TEXT_FILENAMES_NEVER_BINARY = frozenset({
    ".env", "dockerfile", "makefile", "gnumakefile", "readme", "license", "licence",
    "copying", "notice", "changelog", "authors", "codeowners", "procfile", "gemfile",
    "rakefile", "jenkinsfile", "vagrantfile", "justfile", "cmakelists.txt",
    ".gitignore", ".gitattributes", ".dockerignore", ".editorconfig", ".npmrc",
    ".pypirc", ".netrc", ".htpasswd",
})
_BINARY_MAGIC_PREFIXES = (
    b"\x89PNG\r\n\x1a\n",
    b"%PDF-",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\x1f\x8b\x08",
    b"\x7fELF",
    b"SQLite format 3\x00",
    b"PAR1",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"wOFF",
    b"wOF2",
    b"\xca\xfe\xba\xbe",
    b"Rar!\x1a\x07",
    b"7z\xbc\xaf\x27\x1c",
    b"\xfd7zXZ\x00",
    b"BZh",
)
_LOCAL_SECRET_FILE_RE = re.compile(r"(?:^|[\\/])[^\\/]+\.local(?:\.[^\\/]+)?$", re.IGNORECASE)

# Synthetic user allowlist for Windows / POSIX home paths
_SYNTHETIC_USERNAMES = frozenset({
    "user", "users", "operator", "admin", "administrator", "runner", "runneradmin",
    "default", "public", "test", "tester", "alice", "bob", "charlie", "example",
    "sample", "redacted", "owner", "username", "yourname", "your_user", "dev",
    "developer", "ci", "guest", "placeholder", "fake", "dummy", "anon", "anonymous",
    "vscode", "codespace", "gitpod", "ubuntu", "ec2-user", "actions",
})

_WIN_USER_PATH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])[A-Z]:[\\/]+Users[\\/]+([A-Za-z0-9._-]{2,64})(?=[\\/\s\"'`,;:)\]}]|$)"
)
_POSIX_HOME_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:(?:/(?:mnt|cygdrive)/[A-Za-z]|/[A-Za-z])/(?i:Users)|/(?:home|Users))/([A-Za-z0-9._-]{2,64})(?=[\\/\s\"'`,;:)\]}]|$)"
)
_RFC1918_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3})(?![A-Za-z0-9_.-])"
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}))(?![A-Za-z0-9._%+-])"
)
_ALLOWED_EMAIL_DOMAINS = frozenset({
    "example.com", "example.org", "example.net", "example.edu",
    "invalid", "localhost", "test.local", "example.local",
    "users.noreply.github.com",
})
_ALLOWED_EMAIL_EXACT = frozenset({
    "noreply@github.com",
    "action@github.com",
})
_CONSUMER_MAIL_PROVIDER_DOMAINS = frozenset({
    "gmail.com", "googlemail.com",
    "yahoo.com", "ymail.com", "rocketmail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com",
    "proton.me", "protonmail.com", "protonmail.ch", "pm.me",
    "icloud.com", "me.com", "mac.com",
    "ukr.net", "i.ua", "meta.ua", "bigmir.net",
    "mail.ru", "inbox.ru", "list.ru", "bk.ru",
    "yandex.ru", "yandex.com", "yandex.ua", "ya.ru",
    "rambler.ru", "aol.com", "zoho.com",
    "gmx.com", "gmx.de", "gmx.net",
    "tutanota.com", "tuta.io", "tuta.com",
    "fastmail.com", "hey.com",
    "qq.com", "163.com", "126.com",
})
_CONSUMER_MAIL_PROVIDER_PREFIXES = frozenset({
    "gmail", "googlemail", "yahoo", "hotmail", "outlook", "live", "yandex", "protonmail",
})
_PUBLIC_EMAIL_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_GITHUB_REPO_SLUG_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,38})/[a-z0-9._-]{1,100}$"
)
_GITHUB_SCP_REMOTE_RE = re.compile(
    r"^(?i:[a-z0-9._-]+)@(?i:github\.com):([^\s:?#\\]+)$"
)

_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]{3,}")


def _build_credential_rules() -> tuple[tuple[str, tuple[str, ...], re.Pattern[str]], ...]:
    """Build (rule_id, fast_substrings, regex) from split prefixes so this scanner passes self-scan."""
    pem_hdr = "-----" + "BEGIN "
    return (
        (
            "PEM_PRIVATE_KEY",
            ("PRIVATE " + "KEY-----", "PRIVATE " + "KEY BLOCK-----"),
            re.compile(pem_hdr + r"(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP |PKCS8 )?PRIVATE KEY(?: BLOCK)?-----"),
        ),
        ("GOOGLE_API_KEY", ("AI" + "za",), re.compile(r"(?<![A-Za-z0-9])" + "AI" + r"za[0-9A-Za-z\-_]{35}")),
        ("OPENAI_API_KEY", ("sk" + "-",), re.compile(r"(?<![A-Za-z0-9])" + "sk" + r"-(?:proj-)?[A-Za-z0-9_-]{24,}")),
        ("GITHUB_PAT", ("gh" + "p_", "gh" + "o_", "gh" + "u_", "gh" + "s_", "gh" + "r_", "github_" + "pat_"), re.compile(
            r"(?<![A-Za-z0-9])(?:" + "gh" + r"[pousr]_[A-Za-z0-9]{30,}|" + "github_" + r"pat_[A-Za-z0-9_]{22,})"
        )),
        ("SLACK_TOKEN", ("xo" + "xb-", "xo" + "xa-", "xo" + "xp-", "xo" + "xr-", "xo" + "xs-"), re.compile(r"(?<![A-Za-z0-9])" + "xo" + r"x[baprs]-[A-Za-z0-9\-]{12,}")),
        ("AWS_ACCESS_KEY", ("AK" + "IA",), re.compile(r"(?<![A-Za-z0-9])" + "AK" + r"IA[0-9A-Z]{16}(?![A-Za-z0-9])")),
        ("PROVIDER_TOKEN", ("gl" + "pat-", "gs" + "k_", "hf" + "_", "cf" + "at_"), re.compile(
            r"(?<![A-Za-z0-9])(?:" + "gl" + r"pat-[A-Za-z0-9_-]{18,}|"
            + "gs" + r"k_[A-Za-z0-9]{20,}|"
            + "hf" + r"_[A-Za-z0-9]{20,}|"
            + "cf" + r"at_[A-Za-z0-9_-]{20,})"
        )),
    )


_CREDENTIAL_RULES = _build_credential_rules()

# AST Denylist-in-Source anti-pattern detector
_SENSITIVE_VAR_RE = re.compile(
    r"(?i)(?:^|_)(?:FORBIDDEN|DENYLIST|DENY_LIST|BLACKLIST|BLOCKLIST|PRIVATE|INTERNAL|SENSITIVE|PII|LEAK|REDACT_TERMS|BANLIST)(?:_|$)"
)
_SYNTHETIC_LITERAL_RE = re.compile(
    r"(?i)^(?:"
    r"example[a-z0-9._-]*|dummy[a-z0-9._-]*|fake[a-z0-9._-]*|synthetic[a-z0-9._-]*|"
    r"placeholder[a-z0-9._-]*|test[_-]?[a-z0-9._-]*|sample[_-]?[a-z0-9._-]*|"
    r"mock[_-]?[a-z0-9._-]*|redacted[a-z0-9._-]*|foo|bar|baz|qux|"
    r"(?:host|user|node|tenant|channel|city|org|repo|server|device|alert|entity)[_-]?(?:[a-z0-9]{1,3}|\d+)|"
    r"<[a-z0-9_-]+>"
    r")$"
)
_ALL_CAPS_CONST_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")
_REGEX_META_HINT_RE = re.compile(r"(?:\\d|\\w|\\s|\\b|\[\^?[^\]]+\]|\(\?:|\{\d+,?\d*\})")
_NER_IGNORED_LABELS = frozenset({"O", "NONE", "BENIGN"})


def _sha256_8(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:8]


def _strip_invisible_and_nfkc(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    if cleaned.isascii():
        return cleaned
    norm = unicodedata.normalize("NFKC", cleaned)
    if not norm.isascii():
        norm = "".join(ch for ch in norm if unicodedata.category(ch) != "Cf")
    return norm


def _normalize_match_block(text: str) -> tuple[str, str | None]:
    """Return (nfkc_stripped, optional_url_unquoted_nfkc_stripped) preserving line numbers."""
    norm = _strip_invisible_and_nfkc(text)
    unquoted: str | None = None
    if "%" in norm:
        try:
            uq_cur = norm
            for _ in range(5):
                uq_next = urllib.parse.unquote(uq_cur)
                if uq_next == uq_cur:
                    break
                uq_cur = uq_next
            if uq_cur != norm:
                unquoted = _strip_invisible_and_nfkc(uq_cur)
        except Exception:
            unquoted = None
    return norm, unquoted


def _is_reparse_or_symlink(p: Path) -> bool:
    try:
        if p.is_symlink():
            return True
    except OSError:
        return True
    try:
        if os.path.isjunction(p):
            return True
    except (AttributeError, OSError):
        pass
    try:
        lst = os.lstat(p)
        reparse_flag = stat.FILE_ATTRIBUTE_REPARSE_POINT if os.name == "nt" else 0
        if reparse_flag and (lst.st_file_attributes & reparse_flag):
            return True
    except FileNotFoundError:
        return False
    except AttributeError:
        return False
    except OSError:
        return True
    return False


def _symlink_escapes_root(p: Path, root: Path) -> bool:
    try:
        resolved = p.resolve(strict=False)
        root_res = root.resolve(strict=False)
        resolved.relative_to(root_res)
        return False
    except (ValueError, OSError, RuntimeError):
        return True


def _looks_like_bomless_utf16(head: bytes) -> str | None:
    """Detect BOM-less UTF-16LE / UTF-16BE (ASCII or Cyrillic) to prevent encoding bypass."""
    sample = head[:4096]
    if len(sample) < 4:
        return None
    pairs = len(sample) // 2
    if pairs < 2:
        return None
    even = sample[0 : pairs * 2 : 2]
    odd = sample[1 : pairs * 2 : 2]
    even_nul = even.count(0) / pairs
    odd_nul = odd.count(0) / pairs
    even_ascii_ok = sum(1 for b in even if b in (9, 10, 13) or 32 <= b <= 126) / pairs
    odd_ascii_ok = sum(1 for b in odd if b in (9, 10, 13) or 32 <= b <= 126) / pairs
    if odd_nul >= 0.45 and even_nul <= 0.15 and even_ascii_ok >= 0.70:
        return "utf-16-le"
    if even_nul >= 0.45 and odd_nul <= 0.15 and odd_ascii_ok >= 0.70:
        return "utf-16-be"
    # BOM-less UTF-16LE/BE Cyrillic (high byte == 0x04 alongside ASCII 0x00 high bytes)
    odd_cyr_or_nul = (odd.count(0x04) + odd.count(0x00)) / pairs
    even_cyr_or_nul = (even.count(0x04) + even.count(0x00)) / pairs
    if odd.count(0x04) >= 3 and odd_cyr_or_nul >= 0.70 and even_nul <= 0.15:
        return "utf-16-le"
    if even.count(0x04) >= 3 and even_cyr_or_nul >= 0.70 and odd_nul <= 0.15:
        return "utf-16-be"
    return None


def _detect_encoding_and_binary(head: bytes, rel_file: str = "") -> tuple[bool, str]:
    """Return (is_binary, encoding). Never fail-open on BOM-less UTF-16 or NUL-injected text files."""
    p = Path(rel_file) if rel_file else None
    ext = p.suffix.lower() if p is not None else ""
    name = p.name.lower() if p is not None else ""
    is_never_bin_name = (
        ext in _TEXT_EXTS_NEVER_BINARY
        or name in _TEXT_FILENAMES_NEVER_BINARY
        or name.startswith(".env.")
        or name.endswith(".env")
        or name.startswith("dockerfile.")
    )
    if head.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return False, "utf-32"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return False, "utf-16"
    if not is_never_bin_name and head.startswith(_BINARY_MAGIC_PREFIXES):
        return True, "binary"
    bomless_u16 = _looks_like_bomless_utf16(head)
    if bomless_u16 is not None:
        return False, bomless_u16

    has_utf8_bom = head.startswith(b"\xef\xbb\xbf")
    text_enc = "utf-8-sig" if has_utf8_bom else "utf-8"

    if is_never_bin_name or b"\x00" not in head:
        return False, text_enc

    sample = head[3:4096] if has_utf8_bom else head[:4096]
    stripped = sample.replace(b"\x00", b"")
    if stripped:
        ctrl_bytes = sum(1 for b in stripped if b < 32 and b not in (9, 10, 11, 12, 13))
        if ctrl_bytes == 0 or (ctrl_bytes / len(stripped)) <= 0.02:
            check_bytes = stripped
            if len(head) >= 4096 and check_bytes and check_bytes[-1] >= 0x80:
                trim = 0
                while trim < 3 and len(check_bytes) > 1 and (check_bytes[-1] & 0xC0) == 0x80:
                    check_bytes = check_bytes[:-1]
                    trim += 1
                if check_bytes and check_bytes[-1] >= 0xC0:
                    check_bytes = check_bytes[:-1]
            try:
                check_bytes.decode("utf-8")
                return False, text_enc
            except UnicodeDecodeError:
                pass
    return True, "binary"


def _add_term(
    bucket: dict[str, set[str]],
    category: str,
    raw: Any,
    *,
    path_variants: bool = False,
) -> None:
    if not isinstance(raw, str):
        return
    val = _strip_invisible_and_nfkc(raw.strip())
    if len(val) < 3:
        return
    low = val.lower()
    bucket.setdefault(category, set()).add(low)
    if path_variants and ("\\" in low or "/" in low):
        bucket.setdefault(category, set()).add(low.replace("\\", "/"))
        bucket.setdefault(category, set()).add(low.replace("/", "\\"))


def _is_consumer_email_domain(domain: str) -> bool:
    """Return True if domain is invalid or belongs to a consumer/personal webmail provider."""
    d = _strip_invisible_and_nfkc(domain.strip()).lower()
    if not d or len(d) > 253 or not _PUBLIC_EMAIL_DOMAIN_RE.fullmatch(d):
        return True
    if d in _CONSUMER_MAIL_PROVIDER_DOMAINS:
        return True
    for provider in _CONSUMER_MAIL_PROVIDER_DOMAINS:
        if d.endswith("." + provider):
            return True
    labels = d.split(".")
    if labels[0] in _CONSUMER_MAIL_PROVIDER_PREFIXES:
        if len(labels) == 2 or (len(labels) == 3 and labels[1] in {"co", "com", "org", "net"}):
            return True
    return False


def _validate_public_email_domain(raw: Any) -> str | None:
    """Normalize an explicit public project email domain; reject consumer/invalid domains fail-closed."""
    if not isinstance(raw, str):
        return None
    d = _strip_invisible_and_nfkc(raw.strip()).lower()
    if not d or "@" in d or "*" in d or d.startswith(".") or d.endswith("."):
        return None
    if _is_consumer_email_domain(d):
        return None
    return d


def normalize_github_origin_slug(remote_url: str) -> str | None:
    """Normalize a GitHub git remote URL strictly to lowercase 'owner/repo', or None."""
    if not isinstance(remote_url, str):
        return None
    raw = remote_url.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return None
    if any(bad in raw for bad in ("?", "#", "\\", "%")):
        return None

    path_part: str | None = None
    m_scp = _GITHUB_SCP_REMOTE_RE.fullmatch(raw)
    if m_scp is not None:
        path_part = m_scp.group(1)
    else:
        try:
            parsed = urllib.parse.urlparse(raw)
            host = (parsed.hostname or "").lower()
            _ = parsed.port
        except ValueError:
            return None
        if parsed.scheme.lower() not in {"https", "http", "ssh", "git"}:
            return None
        if host != "github.com":
            return None
        if parsed.query or parsed.fragment:
            return None
        path_part = parsed.path

    if not path_part:
        return None
    cleaned = path_part.strip("/")
    if cleaned.lower().endswith(".git"):
        cleaned = cleaned[:-4]
    parts = cleaned.split("/")
    if len(parts) != 2:
        return None
    owner, repo = parts[0].lower(), parts[1].lower()
    if owner in {"", ".", ".."} or repo in {"", ".", ".."}:
        return None
    slug = f"{owner}/{repo}"
    if not _GITHUB_REPO_SLUG_RE.fullmatch(slug):
        return None
    return slug


def _resolve_verified_git_origin_slug(target_root: Path) -> str | None:
    """Resolve verified GitHub origin slug ONLY from actual git remote origin (never directory basename)."""
    if not _is_git_repo(target_root):
        return None
    git_entry = target_root / ".git"
    if _is_reparse_or_symlink(git_entry) and _symlink_escapes_root(git_entry, target_root):
        return None
    try:
        top_proc = subprocess.run(
            ["git", "-C", str(target_root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            timeout=5.0,
            shell=False,
            creationflags=_NO_WINDOW,
        )
        if top_proc.returncode != 0:
            return None
        top_str = top_proc.stdout.decode("utf-8", errors="replace").strip()
        if not top_str:
            return None
        if os.path.normcase(str(Path(top_str).resolve())) != os.path.normcase(str(target_root.resolve())):
            return None

        fetch_proc = subprocess.run(
            ["git", "-C", str(target_root), "remote", "get-url", "--all", "origin"],
            capture_output=True,
            timeout=5.0,
            shell=False,
            creationflags=_NO_WINDOW,
        )
        if fetch_proc.returncode != 0:
            return None
        fetch_urls = [ln.strip() for ln in fetch_proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        if not fetch_urls:
            return None
        fetch_slugs = {normalize_github_origin_slug(u) for u in fetch_urls}
        if None in fetch_slugs or len(fetch_slugs) != 1:
            return None
        slug = next(iter(fetch_slugs))
        assert slug is not None

        push_proc = subprocess.run(
            ["git", "-C", str(target_root), "remote", "get-url", "--push", "--all", "origin"],
            capture_output=True,
            timeout=5.0,
            shell=False,
            creationflags=_NO_WINDOW,
        )
        if push_proc.returncode != 0:
            return None
        push_urls = [ln.strip() for ln in push_proc.stdout.decode("utf-8", errors="replace").splitlines() if ln.strip()]
        if not push_urls:
            return None
        push_slugs = {normalize_github_origin_slug(u) for u in push_urls}
        if push_slugs != {slug}:
            return None
        return slug
    except (OSError, subprocess.TimeoutExpired):
        return None


class CompiledDenylist:
    """Zero-echo compiled representation of external private OPSEC denylist."""

    def __init__(
        self,
        *,
        source_path: str | None,
        loaded: bool,
        term_count: int,
        literal_terms: list[tuple[str, str, re.Pattern[str] | None]],
        regex_rules: list[tuple[str, str, re.Pattern[str]]],
        denylist_sha256_8: str | None = None,
        allowed_public_email_domains: frozenset[str] = frozenset(),
        repo_public_brand_allowlist: dict[str, frozenset[str]] | None = None,
        active_brand_allowlist: frozenset[str] = frozenset(),
        rejected_email_domains_count: int = 0,
    ) -> None:
        self.source_path = source_path
        self.loaded = loaded
        self.term_count = term_count
        self.literal_terms = literal_terms
        self.regex_rules = regex_rules
        self.denylist_sha256_8 = denylist_sha256_8
        self.allowed_public_email_domains = allowed_public_email_domains
        self.repo_public_brand_allowlist = dict(repo_public_brand_allowlist or {})
        self.active_brand_allowlist = active_brand_allowlist
        self.rejected_email_domains_count = rejected_email_domains_count

    def for_repo_origin_slug(
        self,
        repo_origin_slug: str | None,
    ) -> tuple[CompiledDenylist, frozenset[str]]:
        """Return a repo-scoped denylist view applying repo_public_brand_allowlist ONLY on exact origin match."""
        if not repo_origin_slug:
            return self, frozenset()
        active_brands = self.repo_public_brand_allowlist.get(repo_origin_slug, frozenset())
        if not active_brands:
            return self, frozenset()
        exempt_cats = ("denylist:forbidden_literals", "denylist:extra_forbidden_literals")
        filtered_literals = [
            entry
            for entry in self.literal_terms
            if not (entry[0] in exempt_cats and entry[1] in active_brands)
        ]
        scoped = CompiledDenylist(
            source_path=self.source_path,
            loaded=self.loaded,
            term_count=self.term_count,
            literal_terms=filtered_literals,
            regex_rules=self.regex_rules,
            denylist_sha256_8=self.denylist_sha256_8,
            allowed_public_email_domains=self.allowed_public_email_domains,
            repo_public_brand_allowlist=self.repo_public_brand_allowlist,
            active_brand_allowlist=active_brands,
            rejected_email_domains_count=self.rejected_email_domains_count,
        )
        return scoped, active_brands


def resolve_denylist_path(explicit_path: str | Path | None = None) -> Path:
    if explicit_path is not None and str(explicit_path).strip():
        return Path(str(explicit_path).strip())
    env_val = os.environ.get(ENV_DENYLIST_PATH, "").strip()
    if env_val:
        return Path(env_val)
    return DEFAULT_DENYLIST_PATH


def load_private_denylist(
    denylist_path: Path,
    *,
    strict: bool = True,
) -> tuple[CompiledDenylist | None, str | None]:
    """Load and compile external private denylist. Returns (compiled, error_reason).

    Parses output-blocking keys (`forbidden_literals`, `extra_forbidden_literals`,
    `forbidden_regexes`, `source_paths`, or a root JSON list of literals).
    Anonymizer input-mapping tables (e.g. `host_pool_tokens`, `model_name_sanitize`,
    `safety_action_generalize`, `domain_token_replacements`) are intentionally ignored
    because they contain generic public classifier tokens rather than forbidden output terms.
    """
    if not denylist_path.exists() or not denylist_path.is_file():
        if strict:
            return None, "denylist_file_missing"
        return CompiledDenylist(
            source_path=str(denylist_path),
            loaded=False,
            term_count=0,
            literal_terms=[],
            regex_rules=[],
        ), None

    try:
        raw_bytes = denylist_path.read_bytes()
        data = json.loads(raw_bytes.decode("utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"denylist_parse_error:{type(exc).__name__}"

    terms_by_cat: dict[str, set[str]] = {}
    regex_entries: list[tuple[str, str, re.Pattern[str]]] = []
    allowed_email_domains: set[str] = set()
    rejected_email_domains_count = 0
    repo_brand_allowlist: dict[str, frozenset[str]] = {}

    if isinstance(data, list):
        for item in data:
            _add_term(terms_by_cat, "denylist:forbidden_literals", item, path_variants=True)
    elif isinstance(data, dict):
        fl = data.get("forbidden_literals")
        if fl is not None:
            if not isinstance(fl, list):
                return None, "denylist_invalid_type:forbidden_literals"
            for item in fl:
                _add_term(terms_by_cat, "denylist:forbidden_literals", item, path_variants=True)

        efl = data.get("extra_forbidden_literals")
        if efl is not None:
            if not isinstance(efl, list):
                return None, "denylist_invalid_type:extra_forbidden_literals"
            for item in efl:
                _add_term(terms_by_cat, "denylist:extra_forbidden_literals", item, path_variants=True)

        frx = data.get("forbidden_regexes")
        if frx is not None:
            if not isinstance(frx, list):
                return None, "denylist_invalid_type:forbidden_regexes"
            for idx, pat_s in enumerate(frx):
                if isinstance(pat_s, str) and len(pat_s.strip()) >= 3:
                    try:
                        regex_entries.append((f"DENYLIST_REGEX_{idx}", "denylist:forbidden_regexes", re.compile(pat_s.strip(), re.IGNORECASE)))
                    except re.error:
                        return None, f"denylist_invalid_regex:{idx}"

        sp = data.get("source_paths")
        if sp is not None:
            if not isinstance(sp, dict):
                return None, "denylist_invalid_type:source_paths"
            for _k, v in sp.items():
                _add_term(terms_by_cat, "denylist:source_paths", v, path_variants=True)

        aped = data.get("allowed_public_email_domains")
        if aped is not None:
            if not isinstance(aped, list):
                return None, "denylist_invalid_type:allowed_public_email_domains"
            for item in aped:
                if not isinstance(item, str):
                    return None, "denylist_invalid_type:allowed_public_email_domains"
                valid_dom = _validate_public_email_domain(item)
                if valid_dom is not None:
                    allowed_email_domains.add(valid_dom)
                else:
                    rejected_email_domains_count += 1

        rpba = data.get("repo_public_brand_allowlist")
        if rpba is not None:
            if not isinstance(rpba, dict):
                return None, "denylist_invalid_type:repo_public_brand_allowlist"
            seen_repo_slugs: set[str] = set()
            for raw_slug, raw_brands in rpba.items():
                if not isinstance(raw_slug, str) or not isinstance(raw_brands, list):
                    return None, "denylist_invalid_type:repo_public_brand_allowlist"
                slug = _strip_invisible_and_nfkc(raw_slug.strip()).lower()
                if not _GITHUB_REPO_SLUG_RE.fullmatch(slug):
                    return None, "denylist_invalid_repo_slug"
                if slug in seen_repo_slugs:
                    return None, "denylist_duplicate_repo_slug"
                seen_repo_slugs.add(slug)
                brands_set: set[str] = set()
                for brand in raw_brands:
                    if not isinstance(brand, str):
                        return None, "denylist_invalid_type:repo_public_brand_allowlist"
                    norm_b = _strip_invisible_and_nfkc(brand.strip()).lower()
                    if len(norm_b) >= 3:
                        brands_set.add(norm_b)
                if brands_set:
                    repo_brand_allowlist[slug] = frozenset(brands_set)
    else:
        return None, "denylist_invalid_root_type"

    literal_terms: list[tuple[str, str, re.Pattern[str] | None]] = []
    total_terms = len(regex_entries)
    for cat, term_set in sorted(terms_by_cat.items()):
        sorted_terms = sorted(term_set, key=lambda s: (-len(s), s))
        total_terms += len(sorted_terms)
        for term in sorted_terms:
            boundary_re: re.Pattern[str] | None = None
            if len(term) <= 4 and re.fullmatch(r"[a-z0-9_]+", term):
                boundary_re = re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", re.IGNORECASE)
            literal_terms.append((cat, term, boundary_re))

    if total_terms == 0:
        if strict:
            return None, "denylist_empty"
        return CompiledDenylist(
            source_path=str(denylist_path),
            loaded=False,
            term_count=0,
            literal_terms=[],
            regex_rules=[],
            allowed_public_email_domains=frozenset(allowed_email_domains),
            repo_public_brand_allowlist=repo_brand_allowlist,
            rejected_email_domains_count=rejected_email_domains_count,
        ), None

    return CompiledDenylist(
        source_path=str(denylist_path),
        loaded=True,
        term_count=total_terms,
        literal_terms=literal_terms,
        regex_rules=regex_entries,
        denylist_sha256_8=hashlib.sha256(raw_bytes).hexdigest()[:8],
        allowed_public_email_domains=frozenset(allowed_email_domains),
        repo_public_brand_allowlist=repo_brand_allowlist,
        rejected_email_domains_count=rejected_email_domains_count,
    ), None


def _is_git_repo(target_root: Path) -> bool:
    return (target_root / ".git").exists()


def discover_target_files(
    target_root: Path,
    *,
    strict: bool = True,
    denylist_path: Path | None = None,
) -> tuple[list[tuple[str, Path]], list[dict[str, Any]], str | None]:
    """Return (files, discovery_findings, error_reason)."""
    findings: list[dict[str, Any]] = []
    files: list[tuple[str, Path]] = []
    seen_rel: set[str] = set()
    dl_resolved: Path | None = None
    if denylist_path is not None:
        try:
            dl_resolved = denylist_path.resolve(strict=False)
        except OSError:
            dl_resolved = None

    if _is_git_repo(target_root):
        try:
            proc = subprocess.run(
                ["git", "-C", str(target_root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                capture_output=True,
                timeout=5.0,
                shell=False,
                creationflags=_NO_WINDOW,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if strict:
                return [], [], f"git_ls_files_error:{type(exc).__name__}"
            proc = None

        if proc is not None:
            if proc.returncode != 0:
                if strict:
                    return [], [], f"git_ls_files_rc:{proc.returncode}"
            else:
                try:
                    trk = subprocess.run(
                        ["git", "-C", str(target_root), "ls-files", "-z"],
                        capture_output=True,
                        timeout=5.0,
                        shell=False,
                        creationflags=_NO_WINDOW,
                    )
                    if trk.returncode != 0:
                        if strict:
                            return [], [], f"git_ls_files_local_rc:{trk.returncode}"
                    elif trk.stdout:
                        for raw_item in trk.stdout.split(b"\x00"):
                            if not raw_item:
                                continue
                            rel_s = raw_item.decode("utf-8", errors="replace").replace("\\", "/")
                            if _LOCAL_SECRET_FILE_RE.search(rel_s):
                                findings.append({
                                    "rule_id": "TRACKED_LOCAL_FILE",
                                    "category": "opsec:tracked_local_file",
                                    "severity": "P0",
                                    "file": rel_s,
                                    "line": 0,
                                    "col": 0,
                                    "match_sha256_8": _sha256_8(rel_s),
                                    "match_len": len(rel_s),
                                    "detail": "Local-only secret/config file is tracked in git index",
                                })
                except (OSError, subprocess.TimeoutExpired):
                    if strict:
                        return [], [], "git_ls_files_local_check_error"

                for raw_item in proc.stdout.split(b"\x00"):
                    if not raw_item:
                        continue
                    rel_s = raw_item.decode("utf-8", errors="replace").replace("\\", "/")
                    full = target_root / Path(rel_s)
                    if _is_reparse_or_symlink(full):
                        if _symlink_escapes_root(full, target_root):
                            findings.append({
                                "rule_id": "SYMLINK_ESCAPE",
                                "category": "opsec:symlink_escape",
                                "severity": "P0",
                                "file": rel_s,
                                "line": 0,
                                "col": 0,
                                "match_sha256_8": _sha256_8(rel_s),
                                "match_len": len(rel_s),
                                "detail": "Symlink points outside target repository root",
                            })
                        continue
                    if not full.exists() or not full.is_file():
                        continue
                    if dl_resolved is not None:
                        try:
                            if full.resolve(strict=False) == dl_resolved:
                                findings.append({
                                    "rule_id": "DENYLIST_INSIDE_TARGET",
                                    "category": "opsec:denylist_inside_target",
                                    "severity": "P0",
                                    "file": rel_s,
                                    "line": 0,
                                    "col": 0,
                                    "match_sha256_8": _sha256_8(rel_s),
                                    "match_len": len(rel_s),
                                    "detail": "External private denylist file is present inside target repo",
                                })
                                continue
                        except OSError:
                            pass
                    if _LOCAL_SECRET_FILE_RE.search(rel_s):
                        findings.append({
                            "rule_id": "UNIGNORED_LOCAL_FILE",
                            "category": "opsec:local_file",
                            "severity": "P0",
                            "file": rel_s,
                            "line": 0,
                            "col": 0,
                            "match_sha256_8": _sha256_8(rel_s),
                            "match_len": len(rel_s),
                            "detail": "Local-only .local.* file is unignored in target repo",
                        })
                    if rel_s not in seen_rel:
                        seen_rel.add(rel_s)
                        files.append((rel_s, full))
                return sorted(files, key=lambda x: x[0]), findings, None

    # Non-git directory walk (or non-strict fallback)
    walk_errors: list[OSError] = []

    def _on_walk_error(exc: OSError) -> None:
        walk_errors.append(exc)

    for cur_dir, dirnames, filenames in os.walk(target_root, followlinks=False, onerror=_on_walk_error):
        cur_p = Path(cur_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in _SKIP_WALK_DIRS:
                continue
            dp = cur_p / d
            if _is_reparse_or_symlink(dp):
                rel_d = dp.relative_to(target_root).as_posix()
                if _symlink_escapes_root(dp, target_root):
                    findings.append({
                        "rule_id": "SYMLINK_ESCAPE",
                        "category": "opsec:symlink_escape",
                        "severity": "P0",
                        "file": rel_d,
                        "line": 0,
                        "col": 0,
                        "match_sha256_8": _sha256_8(rel_d),
                        "match_len": len(rel_d),
                        "detail": "Directory symlink points outside target root",
                    })
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fn in sorted(filenames):
            fp = cur_p / fn
            rel_s = fp.relative_to(target_root).as_posix()
            if _is_reparse_or_symlink(fp):
                if _symlink_escapes_root(fp, target_root):
                    findings.append({
                        "rule_id": "SYMLINK_ESCAPE",
                        "category": "opsec:symlink_escape",
                        "severity": "P0",
                        "file": rel_s,
                        "line": 0,
                        "col": 0,
                        "match_sha256_8": _sha256_8(rel_s),
                        "match_len": len(rel_s),
                        "detail": "Symlink points outside target root",
                    })
                continue
            if dl_resolved is not None:
                try:
                    if fp.resolve(strict=False) == dl_resolved:
                        findings.append({
                            "rule_id": "DENYLIST_INSIDE_TARGET",
                            "category": "opsec:denylist_inside_target",
                            "severity": "P0",
                            "file": rel_s,
                            "line": 0,
                            "col": 0,
                            "match_sha256_8": _sha256_8(rel_s),
                            "match_len": len(rel_s),
                            "detail": "External private denylist file is present inside target export",
                        })
                        continue
                except OSError:
                    pass
            if _LOCAL_SECRET_FILE_RE.search(rel_s):
                findings.append({
                    "rule_id": "UNIGNORED_LOCAL_FILE",
                    "category": "opsec:local_file",
                    "severity": "P0",
                    "file": rel_s,
                    "line": 0,
                    "col": 0,
                    "match_sha256_8": _sha256_8(rel_s),
                    "match_len": len(rel_s),
                    "detail": "Local-only .local.* file found in target export directory",
                })
            if rel_s not in seen_rel:
                seen_rel.add(rel_s)
                files.append((rel_s, fp))

    if walk_errors and strict:
        return [], [], f"walk_error:{type(walk_errors[0]).__name__}"

    return sorted(files, key=lambda x: x[0]), findings, None


def _make_finding(
    rule_id: str,
    category: str,
    rel_file: str,
    line: int,
    col: int,
    matched: str,
    detail: str,
    *,
    severity: str = "P0",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "file": rel_file,
        "line": line,
        "col": col,
        "match_sha256_8": _sha256_8(matched),
        "match_len": len(matched),
        "detail": detail,
    }


def _line_col_from_offset(text: str, offset: int, base_line: int) -> tuple[int, int]:
    nl_count = text.count("\n", 0, offset)
    last_nl = text.rfind("\n", 0, offset)
    col = (offset - last_nl) if last_nl >= 0 else (offset + 1)
    return base_line + nl_count, col


def _scan_text_block(
    text: str,
    base_line: int,
    rel_file: str,
    denylist: CompiledDenylist,
    *,
    en_only: bool = True,
) -> list[dict[str, Any]]:
    """Fast single-pass block scanner (100x faster than per-line regex loops on large JSONL)."""
    hits: list[dict[str, Any]] = []
    if not text:
        return hits

    # Fast-path: normalize when non-ASCII, URL-encoding, or NUL bytes are present
    needs_norm = (not text.isascii()) or ("%" in text) or ("\x00" in text)
    if needs_norm:
        text_no_nul = text.replace("\x00", "") if "\x00" in text else text
        scan_norm, scan_unquoted = _normalize_match_block(text_no_nul)
    else:
        scan_norm, scan_unquoted = text, None
    norm_views = (scan_norm,) if scan_unquoted is None else (scan_norm, scan_unquoted)

    # 1. External private denylist literals (C-level str.find fast-path) & regexes
    for view in norm_views:
        view_low = view.lower()
        for cat, term, boundary_re in denylist.literal_terms:
            if term not in view_low:
                continue
            if boundary_re is not None:
                for m in boundary_re.finditer(view):
                    ln, col = _line_col_from_offset(view, m.start(), base_line)
                    hits.append(_make_finding(
                        "PRIVATE_DENYLIST_LITERAL",
                        cat,
                        rel_file,
                        ln,
                        col,
                        m.group(0),
                        f"Matched external private denylist term ({cat})",
                    ))
            else:
                pos = 0
                tlen = len(term)
                while True:
                    idx = view_low.find(term, pos)
                    if idx < 0:
                        break
                    ln, col = _line_col_from_offset(view_low, idx, base_line)
                    hits.append(_make_finding(
                        "PRIVATE_DENYLIST_LITERAL",
                        cat,
                        rel_file,
                        ln,
                        col,
                        view_low[idx : idx + tlen],
                        f"Matched external private denylist term ({cat})",
                    ))
                    pos = idx + tlen

        for rule_id, cat, pat in denylist.regex_rules:
            for m in pat.finditer(view):
                if (
                    denylist.active_brand_allowlist
                    and cat == "denylist:forbidden_regexes"
                    and _strip_invisible_and_nfkc(m.group(0).strip()).lower() in denylist.active_brand_allowlist
                ):
                    continue
                ln, col = _line_col_from_offset(view, m.start(), base_line)
                hits.append(_make_finding(
                    rule_id,
                    cat,
                    rel_file,
                    ln,
                    col,
                    m.group(0),
                    f"Matched external private denylist regex ({cat})",
                ))

        # 2. Generic Windows / POSIX non-synthetic home paths (substring pre-filter)
        if "users" in view_low:
            for m in _WIN_USER_PATH_RE.finditer(view):
                user_seg = m.group(1).strip().lower()
                if user_seg not in _SYNTHETIC_USERNAMES:
                    ln, col = _line_col_from_offset(view, m.start(), base_line)
                    hits.append(_make_finding(
                        "WINDOWS_USER_PATH",
                        "generic:os_user_path",
                        rel_file,
                        ln,
                        col,
                        m.group(0),
                        "Non-synthetic Windows user home path detected",
                    ))

        if "/home/" in view_low or "/users/" in view_low:
            for m in _POSIX_HOME_PATH_RE.finditer(view):
                user_seg = m.group(1).strip().lower()
                if user_seg not in _SYNTHETIC_USERNAMES:
                    ln, col = _line_col_from_offset(view, m.start(), base_line)
                    hits.append(_make_finding(
                        "POSIX_USER_PATH",
                        "generic:os_user_path",
                        rel_file,
                        ln,
                        col,
                        m.group(0),
                        "Non-synthetic POSIX user home path detected",
                    ))

        # 3. RFC1918 private IPv4 addresses (scanned on normalized views to block NUL/ZW/URL bypass)
        if "." in view:
            for m in _RFC1918_IPV4_RE.finditer(view):
                raw_ip = m.group(1)
                try:
                    ipaddress.IPv4Address(raw_ip)
                except ValueError:
                    continue
                ln, col = _line_col_from_offset(view, m.start(), base_line)
                hits.append(_make_finding(
                    "RFC1918_PRIVATE_IP",
                    "generic:private_ip",
                    rel_file,
                    ln,
                    col,
                    raw_ip,
                    "RFC1918 private IPv4 address detected",
                ))

        # 4. Non-example email addresses (excluding @users.noreply.github.com, example.*,
        #    and explicitly approved non-consumer project domains from external local config)
        if "@" in view:
            for m in _EMAIL_RE.finditer(view):
                full_email = m.group(1).lower()
                domain = m.group(2).lower()
                if full_email in _ALLOWED_EMAIL_EXACT:
                    continue
                if domain in _ALLOWED_EMAIL_DOMAINS or domain.endswith(".users.noreply.github.com"):
                    continue
                if (
                    domain in denylist.allowed_public_email_domains
                    and not _is_consumer_email_domain(domain)
                ):
                    continue
                ln, col = _line_col_from_offset(view, m.start(), base_line)
                hits.append(_make_finding(
                    "PRIVATE_EMAIL_ADDRESS",
                    "generic:email",
                    rel_file,
                    ln,
                    col,
                    full_email,
                    "Non-synthetic email address detected",
                ))

        # 5. Raw credentials / API keys / PEM blocks (substring pre-filtered on normalized view)
        for rule_id, markers, pat in _CREDENTIAL_RULES:
            if not any(mk in view for mk in markers):
                continue
            for m in pat.finditer(view):
                val = m.group(0)
                if len(set(val)) <= 3:
                    continue
                ln, col = _line_col_from_offset(view, m.start(), base_line)
                hits.append(_make_finding(
                    rule_id,
                    "generic:credential",
                    rel_file,
                    ln,
                    col,
                    val,
                    f"Potential raw credential/secret matched ({rule_id})",
                ))

        # 6. Cyrillic tokens in EN-only public repos (scanned on normalized view to catch %D0%9F)
        if en_only and not view.isascii():
            for m in _CYRILLIC_RE.finditer(view):
                ln, col = _line_col_from_offset(view, m.start(), base_line)
                hits.append(_make_finding(
                    "CYRILLIC_TEXT_IN_EN_REPO",
                    "generic:cyrillic_in_en_repo",
                    rel_file,
                    ln,
                    col,
                    m.group(0),
                    "Cyrillic text detected in EN-only public repository",
                ))

    return hits


def _fold_ast_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("utf-8", errors="ignore")
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_ast_str(node.left)
        right = _fold_ast_str(node.right)
        if left is not None and right is not None:
            return left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                folded = _fold_ast_str(val.value)
            else:
                folded = _fold_ast_str(val)
            if folded is None:
                return None
            parts.append(folded)
        return "".join(parts)
    return None


def _extract_collection_strings(node: ast.AST) -> tuple[list[str], bool]:
    """Extract literal strings from collections/calls/comprehensions and detect b64/hex obfuscation at any depth."""
    strings: list[str] = []
    obfuscated = False
    _OBF_CALLS = frozenset({"b64decode", "urlsafe_b64decode", "fromhex", "decodebytes"})

    def _walk(n: ast.AST) -> None:
        nonlocal obfuscated
        folded = _fold_ast_str(n)
        if folded is not None:
            strings.append(folded)
            return
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            for el in n.elts:
                _walk(el)
            return
        if isinstance(n, ast.Dict):
            for k in n.keys:
                if k is not None:
                    _walk(k)
            for v in n.values:
                _walk(v)
            return
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            _walk(n.elt)
            for gen in n.generators:
                _walk(gen.iter)
            return
        if isinstance(n, ast.DictComp):
            _walk(n.key)
            _walk(n.value)
            for gen in n.generators:
                _walk(gen.iter)
            return
        if isinstance(n, ast.Call):
            fn = n.func
            fn_name = ""
            if isinstance(fn, ast.Name):
                fn_name = fn.id
            elif isinstance(fn, ast.Attribute):
                fn_name = fn.attr
            if fn_name == "compile":
                return
            if fn_name in _OBF_CALLS:
                obfuscated = True
                return
            # Recurse into receiver (e.g. bytes.fromhex(...).decode()) and arguments
            if isinstance(fn, ast.Attribute):
                _walk(fn.value)
            for a in n.args:
                _walk(a)
            for kw in n.keywords:
                _walk(kw.value)
            return

    _walk(node)
    return strings, obfuscated


_CLI_FLAG_TOKEN_RE = re.compile(r"^--[a-z0-9][a-z0-9_=-]{1,64}(?:=\*)?$", re.IGNORECASE)
_PYTHON_DUNDER_RE = re.compile(r"^__[a-z0-9_]+__$")
_STANDARD_SECURITY_VOCAB = frozenset({
    "authorization", "proxy-authorization", "cookie", "cookies",
    "set-cookie", "set_cookie", "set_cookies", "x-api-key", "x-auth-token",
    "x-session-token", "x-csrf-token", "x-xsrf-token", "api-key", "api_key",
    "apikey", "token", "access_token", "id_token", "refresh_token",
    "secret", "password", "passwd", "pwd", "private_key", "sig", "signature",
    "auth", "session", "sessionid", "csrf", "csrf_token", "xsrf", "key",
    "code", "eval", "exec", "python", "script", "lambda", "command",
    "shell", "import", "prototype", "constructor", "bearer", "basic",
})


def _is_non_synthetic_sensitive_token(val: str) -> bool:
    s = val.strip()
    if len(s) < 3:
        return False
    if _SYNTHETIC_LITERAL_RE.fullmatch(s) or _ALL_CAPS_CONST_RE.fullmatch(s):
        return False
    if _CLI_FLAG_TOKEN_RE.fullmatch(s) or _PYTHON_DUNDER_RE.fullmatch(s):
        return False
    if s.lower() in _STANDARD_SECURITY_VOCAB:
        return False
    if _REGEX_META_HINT_RE.search(s):
        return False
    if len(s.split()) >= 4:
        return False
    return True


def _scan_python_ast(
    src: str,
    rel_file: str,
    denylist: CompiledDenylist,
) -> list[dict[str, Any]]:
    """Detect denylist-in-source anti-pattern, obfuscated denylists, and concat-split denylist bypasses."""
    findings: list[dict[str, Any]] = []
    try:
        tree = ast.parse(src, filename=rel_file)
    except (SyntaxError, ValueError) as exc:
        lineno = int(exc.lineno or 0) if isinstance(exc, SyntaxError) else 0
        offset = int(exc.offset or 0) if isinstance(exc, SyntaxError) else 0
        findings.append(_make_finding(
            "PYTHON_SYNTAX_UNPARSEABLE",
            "ast:syntax_error",
            rel_file,
            lineno,
            offset,
            rel_file,
            "Python file could not be parsed for AST OPSEC audit",
            severity="P1",
        ))
        return findings

    # 1. Check constant-folded string/bytes/f-string concatenations against external denylist
    for node in ast.walk(tree):
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add)) or isinstance(node, ast.JoinedStr):
            folded = _fold_ast_str(node)
            if folded and len(folded) >= 3:
                norm_f, uq_f = _normalize_match_block(folded)
                views_f = (norm_f,) if uq_f is None else (norm_f, uq_f)
                for vf in views_f:
                    vf_low = vf.lower()
                    for cat, term, boundary_re in denylist.literal_terms:
                        if term not in vf_low:
                            continue
                        if boundary_re is not None:
                            for m in boundary_re.finditer(vf):
                                findings.append(_make_finding(
                                    "AST_CONCAT_DENYLIST_BYPASS",
                                    cat,
                                    rel_file,
                                    int(node.lineno),
                                    int(node.col_offset) + 1,
                                    m.group(0),
                                    f"Concatenated Python string literal matched external denylist ({cat})",
                                ))
                        else:
                            findings.append(_make_finding(
                                "AST_CONCAT_DENYLIST_BYPASS",
                                cat,
                                rel_file,
                                int(node.lineno),
                                int(node.col_offset) + 1,
                                term,
                                f"Concatenated Python string literal matched external denylist ({cat})",
                            ))

    # 2. Check sensitive-named collections embedding >3 non-synthetic literals (denylist-in-source anti-pattern)
    for node in ast.walk(tree):
        target_names: list[str] = []
        val_node: ast.AST | None = None
        if isinstance(node, ast.Assign):
            val_node = node.value
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    target_names.append(tgt.id)
                elif isinstance(tgt, ast.Attribute):
                    target_names.append(tgt.attr)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            val_node = node.value
            if isinstance(node.target, ast.Name):
                target_names.append(node.target.id)
            elif isinstance(node.target, ast.Attribute):
                target_names.append(node.target.attr)
        else:
            continue

        if val_node is None or not target_names:
            continue
        matched_names = [n for n in target_names if _SENSITIVE_VAR_RE.search(n)]
        if not matched_names:
            continue

        if all(re.search(r"(?i)(?:REGEX(?:ES)?|PATTERNS?|RULES?)$", n) for n in matched_names):
            continue

        lits, obfuscated = _extract_collection_strings(val_node)
        lineno = int(node.lineno)
        col = int(node.col_offset) + 1
        var_name = matched_names[0]

        if obfuscated:
            findings.append(_make_finding(
                "AST_OBFUSCATED_DENYLIST",
                "ast:embedded_denylist",
                rel_file,
                lineno,
                col,
                var_name,
                f"Obfuscated (base64/hex) sensitive collection in '{var_name}'",
            ))
            continue

        non_synth = [s for s in lits if _is_non_synthetic_sensitive_token(s)]
        if len(lits) > 3 and len(non_synth) >= 3 and (len(non_synth) / len(lits)) >= 0.25:
            findings.append(_make_finding(
                "AST_EMBEDDED_DENYLIST",
                "ast:embedded_denylist",
                rel_file,
                lineno,
                col,
                f"{var_name}:{len(non_synth)}",
                f"Embedded denylist-in-source anti-pattern in '{var_name}' ({len(non_synth)} non-synthetic literals)",
            ))

    return findings


def _run_live_ner_probe(
    samples: list[tuple[str, int, str]],
    *,
    ner_url: str,
    timeout_s: float,
    samples_total_override: int | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], str | None]:
    """Query live Airlock NER v5 (/health + /scan) with zero-echo reporting."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = ner_url.rstrip("/")
    try:
        req = urllib.request.Request(f"{base}/health", method="GET")
        with opener.open(req, timeout=min(timeout_s, 2.0)) as resp:
            health = json.loads(resp.read().decode("utf-8", errors="replace"))
        if not isinstance(health, dict) or not health.get("ok"):
            return [], {"enabled": True, "reachable": False}, "live_ner_unhealthy"
    except (OSError, urllib.error.URLError, http.client.HTTPException, ValueError) as exc:
        return [], {"enabled": True, "reachable": False, "error": type(exc).__name__}, f"live_ner_unreachable:{type(exc).__name__}"

    def _post_scan(text: str) -> Any:
        payload = json.dumps({"text": text}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/scan",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    findings: list[dict[str, Any]] = []
    scanned_chunks = 0
    samples_total = max(len(samples), int(samples_total_override)) if samples_total_override is not None else len(samples)
    samples_truncated = samples_total > 120
    for rel_file, lineno, chunk in samples[:120]:
        if len(chunk.strip()) < 4:
            continue
        scanned_chunks += 1
        try:
            res = _post_scan(chunk[:380])
        except (OSError, urllib.error.URLError, http.client.HTTPException, ValueError) as exc:
            return findings, {
                "enabled": True,
                "reachable": False,
                "scanned_chunks": scanned_chunks,
                "samples_total": samples_total,
                "samples_truncated": samples_truncated,
            }, f"live_ner_scan_error:{type(exc).__name__}"
        if not isinstance(res, dict):
            return findings, {
                "enabled": True,
                "reachable": False,
                "scanned_chunks": scanned_chunks,
                "samples_total": samples_total,
                "samples_truncated": samples_truncated,
            }, "live_ner_scan_error:InvalidPayloadType"
        if res.get("ok") is not True:
            return findings, {
                "enabled": True,
                "reachable": False,
                "scanned_chunks": scanned_chunks,
                "samples_total": samples_total,
                "samples_truncated": samples_truncated,
            }, "live_ner_scan_error:ResponseNotOk"
        raw_pii_cnt = res.get("pii_count")
        if raw_pii_cnt is None or isinstance(raw_pii_cnt, bool):
            return findings, {
                "enabled": True,
                "reachable": False,
                "scanned_chunks": scanned_chunks,
                "samples_total": samples_total,
                "samples_truncated": samples_truncated,
            }, "live_ner_scan_error:InvalidPiiCount"
        try:
            pii_cnt = int(raw_pii_cnt)
        except (TypeError, ValueError):
            return findings, {
                "enabled": True,
                "reachable": False,
                "scanned_chunks": scanned_chunks,
                "samples_total": samples_total,
                "samples_truncated": samples_truncated,
            }, "live_ner_scan_error:InvalidPiiCount"
        if pii_cnt < 0:
            return findings, {
                "enabled": True,
                "reachable": False,
                "scanned_chunks": scanned_chunks,
                "samples_total": samples_total,
                "samples_truncated": samples_truncated,
            }, "live_ner_scan_error:InvalidPiiCount"
        if pii_cnt == 0:
            continue
        emitted_for_chunk = 0
        raw_spans = res.get("spans")
        for sp in raw_spans if isinstance(raw_spans, list) else []:
            if not isinstance(sp, dict):
                continue
            lbl = str(sp.get("label") or "").upper()
            if lbl in _NER_IGNORED_LABELS:
                continue
            try:
                st = int(sp.get("start") or 0)
                en = int(sp.get("end") or 0)
                score = round(float(sp.get("score") or 0.0), 4)
            except (TypeError, ValueError):
                st, en, score = 0, 0, 0.0
            span_txt = chunk[st:en] if 0 <= st < en <= len(chunk) else f"{lbl}:{st}:{en}"
            findings.append(_make_finding(
                f"LIVE_NER_{lbl or 'ENTITY'}",
                "ner:airlock_v5",
                rel_file,
                lineno,
                st + 1,
                span_txt,
                f"Airlock NER detected entity label={lbl or 'UNKNOWN'} score={score}",
            ))
            emitted_for_chunk += 1
        # Fail-closed: if /scan reported pii_count > 0 without spans (e.g. labels-only schema), still block!
        if emitted_for_chunk == 0:
            raw_labels = res.get("labels")
            labels: list[str] = []
            if isinstance(raw_labels, list):
                for item in raw_labels:
                    raw_lb = item.get("label") if isinstance(item, dict) else item
                    s_lb = re.sub(r"[^A-Za-z0-9_]+", "_", str(raw_lb or "").strip()).strip("_").upper()
                    if s_lb:
                        labels.append(s_lb)
            non_ignored = [lb for lb in labels if lb not in _NER_IGNORED_LABELS] or ["DETECTED"]
            for lb in non_ignored:
                findings.append(_make_finding(
                    f"LIVE_NER_{lb}",
                    "ner:airlock_v5",
                    rel_file,
                    lineno,
                    1,
                    f"{rel_file}:{lineno}:{lb}",
                    f"Airlock NER reported pii_count={pii_cnt} (label={lb}, spanless fail-closed)",
                ))

    return findings, {
        "enabled": True,
        "reachable": True,
        "scanned_chunks": scanned_chunks,
        "samples_total": samples_total,
        "samples_truncated": samples_truncated,
    }, None


def scan_repository(
    target_root: Path,
    *,
    denylist_path: Path | None = None,
    strict: bool = True,
    allow_missing_denylist: bool = False,
    en_only: bool = True,
    live_ner: bool = False,
    ner_url: str = DEFAULT_NER_URL,
    ner_timeout: float = 3.0,
    max_findings: int = 200,
) -> tuple[dict[str, Any], int]:
    """Execute full-repository fail-closed OPSEC scan. Returns (report_dict, exit_code)."""
    t0 = time.monotonic()
    max_findings = max(1, int(max_findings))
    raw_timeout = float(ner_timeout)
    ner_timeout = raw_timeout if (math.isfinite(raw_timeout) and raw_timeout > 0.0) else 3.0
    ner_timeout = max(0.2, min(60.0, ner_timeout))
    resolved_target = Path(target_root).resolve()
    dl_path = resolve_denylist_path(denylist_path)

    if not resolved_target.exists() or not resolved_target.is_dir():
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "status": "ERROR",
            "verdict": "CONFIG_MISSING_FAIL_CLOSED",
            "exit_code": 2,
            "reason": "target_root_missing_or_not_dir",
            "target_root": str(resolved_target),
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }, 2

    denylist, dl_err = load_private_denylist(dl_path, strict=(strict and not allow_missing_denylist))
    if dl_err is not None or denylist is None:
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "status": "ERROR",
            "verdict": "CONFIG_MISSING_FAIL_CLOSED",
            "exit_code": 2,
            "reason": dl_err or "denylist_load_failed",
            "denylist_loaded": False,
            "target_root": str(resolved_target),
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }, 2

    files, discovery_findings, disc_err = discover_target_files(
        resolved_target,
        strict=strict,
        denylist_path=dl_path,
    )
    if disc_err is not None:
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "status": "ERROR",
            "verdict": "CONFIG_MISSING_FAIL_CLOSED",
            "exit_code": 2,
            "reason": disc_err,
            "denylist_loaded": denylist.loaded,
            "target_root": str(resolved_target),
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }, 2

    repo_origin_slug = _resolve_verified_git_origin_slug(resolved_target)
    effective_denylist, active_brands = denylist.for_repo_origin_slug(repo_origin_slug)

    all_findings: list[dict[str, Any]] = list(discovery_findings)
    scanned_files = 0
    skipped_binary = 0
    decode_errors = 0
    ner_samples: list[tuple[str, int, str]] = []
    ner_samples_total = 0

    for rel_file, fp in files:
        try:
            st = fp.stat()
            with fp.open("rb") as fb:
                head = fb.read(8192)
        except OSError as exc:
            if strict:
                return {
                    "schema": SCHEMA_VERSION,
                    "ok": False,
                    "status": "ERROR",
                    "verdict": "CONFIG_MISSING_FAIL_CLOSED",
                    "exit_code": 2,
                    "reason": f"file_read_error:{type(exc).__name__}",
                    "target_root": str(resolved_target),
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                }, 2
            decode_errors += 1
            continue

        is_bin, enc = _detect_encoding_and_binary(head, rel_file=rel_file)
        if is_bin:
            skipped_binary += 1
            # Fail-closed streamed binary guard: catch denylist + credentials + emails + RFC1918 + OS paths
            # even in NUL-injected extensionless files (.env, README) or >50MB blobs (zero-OOM).
            try:
                with fp.open("rb") as bfh:
                    prev_tail = b""
                    while True:
                        raw_chunk = bfh.read(1048576)
                        if not raw_chunk:
                            break
                        window = prev_tail + raw_chunk
                        prev_tail = raw_chunk[-4096:] if len(raw_chunk) > 4096 else raw_chunk
                        cleaned_chunk = window.replace(b"\x00", b"").decode("utf-8", errors="replace")
                        bin_hits = _scan_text_block(cleaned_chunk, 0, rel_file, effective_denylist, en_only=False)
                        for bh in bin_hits:
                            bh["line"] = 0
                            bh["col"] = 0
                        all_findings.extend(bin_hits)
            except OSError as exc:
                if strict:
                    return {
                        "schema": SCHEMA_VERSION,
                        "ok": False,
                        "status": "ERROR",
                        "verdict": "CONFIG_MISSING_FAIL_CLOSED",
                        "exit_code": 2,
                        "reason": f"file_read_error:{type(exc).__name__}",
                        "target_root": str(resolved_target),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }, 2
                decode_errors += 1
            continue

        scanned_files += 1
        is_py = rel_file.lower().endswith(".py")
        collect_ner = live_ner and (
            rel_file.lower().endswith((".md", ".txt", ".py", ".cff", ".toml", ".yml", ".yaml"))
        )

        if st.st_size > _LARGE_FILE_STREAM_THRESHOLD and not is_py:
            try:
                with fp.open("r", encoding=enc, errors="replace") as fh:
                    cur_line = 1
                    buf_lines: list[str] = []
                    buf_chars = 0
                    for line in fh:
                        if collect_ner:
                            stripped = line.strip()
                            if 12 <= len(stripped) <= 380 and any(ch.isalpha() for ch in stripped):
                                ner_samples_total += 1
                                if len(ner_samples) < 120:
                                    ner_samples.append((rel_file, cur_line + len(buf_lines), stripped))
                        buf_lines.append(line)
                        buf_chars += len(line)
                        if buf_chars >= 1048576:
                            chunk_s = "".join(buf_lines)
                            all_findings.extend(_scan_text_block(chunk_s, cur_line, rel_file, effective_denylist, en_only=en_only))
                            overlap_cnt = min(8, max(0, len(buf_lines) - 1))
                            advance = len(buf_lines) - overlap_cnt
                            cur_line += advance
                            buf_lines = buf_lines[-overlap_cnt:] if overlap_cnt > 0 else []
                            buf_chars = sum(len(x) for x in buf_lines)
                    if buf_lines:
                        chunk_s = "".join(buf_lines)
                        all_findings.extend(_scan_text_block(chunk_s, cur_line, rel_file, effective_denylist, en_only=en_only))
            except (OSError, LookupError) as exc:
                if strict:
                    return {
                        "schema": SCHEMA_VERSION,
                        "ok": False,
                        "status": "ERROR",
                        "verdict": "CONFIG_MISSING_FAIL_CLOSED",
                        "exit_code": 2,
                        "reason": f"file_read_error:{type(exc).__name__}",
                        "target_root": str(resolved_target),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }, 2
                decode_errors += 1
        else:
            try:
                raw_text = fp.read_bytes().decode(enc, errors="replace")
            except (OSError, LookupError) as exc:
                if strict:
                    return {
                        "schema": SCHEMA_VERSION,
                        "ok": False,
                        "status": "ERROR",
                        "verdict": "CONFIG_MISSING_FAIL_CLOSED",
                        "exit_code": 2,
                        "reason": f"file_read_error:{type(exc).__name__}",
                        "target_root": str(resolved_target),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }, 2
                decode_errors += 1
                continue
            all_findings.extend(_scan_text_block(raw_text, 1, rel_file, effective_denylist, en_only=en_only))
            if collect_ner:
                for lineno, line in enumerate(raw_text.splitlines(), 1):
                    stripped = line.strip()
                    if 12 <= len(stripped) <= 380 and any(ch.isalpha() for ch in stripped):
                        ner_samples_total += 1
                        if len(ner_samples) < 120:
                            ner_samples.append((rel_file, lineno, stripped))
            if is_py:
                all_findings.extend(_scan_python_ast(raw_text, rel_file, effective_denylist))

    ner_meta: dict[str, Any] = {"enabled": False}
    if live_ner:
        ner_hits, ner_meta, ner_err = _run_live_ner_probe(
            ner_samples,
            ner_url=ner_url,
            timeout_s=ner_timeout,
            samples_total_override=ner_samples_total,
        )
        if ner_err is not None and strict:
            return {
                "schema": SCHEMA_VERSION,
                "ok": False,
                "status": "ERROR",
                "verdict": "CONFIG_MISSING_FAIL_CLOSED",
                "exit_code": 2,
                "reason": ner_err,
                "denylist_loaded": denylist.loaded,
                "live_ner": ner_meta,
                "target_root": str(resolved_target),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }, 2
        all_findings.extend(ner_hits)

    # Deduplicate identical findings on the same (rule_id, file, line, col, match_sha256_8)
    deduped: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int, int, str]] = set()
    for f in all_findings:
        key = (f["rule_id"], f["file"], f["line"], f["col"], f["match_sha256_8"])
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f)

    total_findings = len(deduped)
    p0_count = sum(1 for f in deduped if f["severity"] == "P0")
    p1_count = sum(1 for f in deduped if f["severity"] == "P1")
    exit_code = 1 if total_findings > 0 else 0
    verdict = "LEAK_BLOCKED" if exit_code == 1 else "PASS"

    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "ok": exit_code == 0,
        "status": "PASS" if exit_code == 0 else "FAIL",
        "verdict": verdict,
        "exit_code": exit_code,
        "target_root": str(resolved_target),
        "strict": strict,
        "allow_missing_denylist": allow_missing_denylist,
        "en_only": en_only,
        "denylist_loaded": denylist.loaded,
        "denylist_term_count": denylist.term_count,
        "denylist_sha256_8": denylist.denylist_sha256_8,
        "allowed_public_email_domains_count": len(denylist.allowed_public_email_domains),
        "rejected_email_domains_count": denylist.rejected_email_domains_count,
        "repo_brand_allowlist_matched": bool(active_brands),
        "active_repo_brand_allowlist_count": len(active_brands),
        "files_discovered": len(files),
        "files_scanned": scanned_files,
        "files_skipped_binary": skipped_binary,
        "decode_errors": decode_errors,
        "live_ner": ner_meta,
        "p0_count": p0_count,
        "p1_count": p1_count,
        "total_findings": total_findings,
        "findings_truncated": total_findings > max_findings,
        "findings": deduped[:max_findings],
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
    return report, exit_code


def _reconfigure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, OSError, ValueError):
            pass


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="public_opsec_gate.py",
        description="Fail-closed Public Release OPSEC & PII Gate (100% repo scan, zero-echo).",
    )
    ap.add_argument(
        "target_pos",
        nargs="?",
        default=None,
        help="Target repository or release directory to scan (default: current directory).",
    )
    ap.add_argument(
        "--repo-root",
        "--target",
        dest="repo_root",
        default=None,
        help="Target repository or release directory to scan.",
    )
    ap.add_argument(
        "--denylist",
        default=None,
        help=f"Path to external local-only private denylist JSON (env: {ENV_DENYLIST_PATH}).",
    )
    ap.add_argument(
        "--strict",
        action="store_true",
        default=False,
        help="Enforce strict fail-closed mode (default unless --allow-missing-denylist is set).",
    )
    ap.add_argument(
        "--allow-missing-denylist",
        action="store_true",
        default=False,
        help="Allow running generic rules only when external denylist is absent (overridden by --strict).",
    )
    ap.add_argument(
        "--allow-cyrillic",
        action="store_true",
        default=False,
        help="Allow Cyrillic text in target repository (disables EN-only Cyrillic check).",
    )
    ap.add_argument(
        "--live-ner",
        action="store_true",
        default=False,
        help=f"Enable optional live Airlock NER v5 scan via {DEFAULT_NER_URL}.",
    )
    ap.add_argument(
        "--ner-url",
        default=DEFAULT_NER_URL,
        help=f"Airlock NER v5 base URL (default: {DEFAULT_NER_URL}).",
    )
    ap.add_argument(
        "--ner-timeout",
        type=float,
        default=3.0,
        help="Per-request timeout in seconds for --live-ner (default: 3.0).",
    )
    ap.add_argument(
        "--max-findings",
        type=int,
        default=200,
        help="Maximum findings to include in JSON output (default: 200).",
    )
    ap.add_argument(
        "--json",
        dest="emit_json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON report to stdout.",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    _reconfigure_utf8_streams()
    ap = build_parser()
    args = ap.parse_args(argv)

    target_raw = args.repo_root or args.target_pos or "."
    allow_missing_dl = bool(args.allow_missing_denylist and not args.strict)

    report, rc = scan_repository(
        Path(target_raw),
        denylist_path=Path(args.denylist) if args.denylist else None,
        strict=True,
        allow_missing_denylist=allow_missing_dl,
        en_only=not args.allow_cyrillic,
        live_ner=args.live_ner,
        ner_url=args.ner_url,
        ner_timeout=float(args.ner_timeout),
        max_findings=max(1, int(args.max_findings)),
    )

    if args.emit_json:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    else:
        if rc == 0:
            print(
                f"[public-opsec-gate] PASS | files={report['files_scanned']} "
                f"denylist_terms={report['denylist_term_count']} elapsed_ms={report['elapsed_ms']}"
            )
        elif rc == 1:
            print(
                f"[public-opsec-gate] LEAK_BLOCKED | findings={report['total_findings']} "
                f"(P0={report['p0_count']}, P1={report['p1_count']}) files={report['files_scanned']} "
                f"elapsed_ms={report['elapsed_ms']}"
            )
            for f in report["findings"][:20]:
                print(
                    f"  - [{f['severity']}] {f['rule_id']} {f['file']}:{f['line']}:{f['col']} "
                    f"(sha256[:8]={f['match_sha256_8']}, len={f['match_len']}) -- {f['detail']}"
                )
        else:
            print(
                f"[public-opsec-gate] CONFIG_MISSING_FAIL_CLOSED | reason={report.get('reason')} "
                f"elapsed_ms={report.get('elapsed_ms')}"
            )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
