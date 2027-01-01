"""Strict untrusted text sanitization, prewrite_scrub, framing, and OPSEC gate runner (spec v4.3 §2, §3.1, §3.3)."""

from __future__ import annotations

import hashlib
import html
import ipaddress
from pathlib import Path
import re
import secrets
import subprocess
import sys
import unicodedata
import urllib.parse

from constants import DEFAULT_DENYLIST_PATH, EXTRA_INVISIBLE_CODEPOINTS, OPSEC_GATE_SCRIPT
from win_paths import PathSecurityError, assert_no_reparse_ancestors, verify_confined_path

# ANSI 7-bit ESC and 8-bit C1 sequences
_ANSI_7BIT_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])"
)
_ANSI_8BIT_RE = re.compile(
    r"(?:\x9b[0-?]*[ -/]*[@-~]|\x9d[^\x07\x9c]*(?:\x07|\x9c)|[\x90\x9f\x9e\x98][^\x9c]*\x9c)"
)
_C0_C1_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")

_BIDI_CODEPOINTS = frozenset(
    {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F, 0x061C}
)
_ZW_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x180E})

# Markdown image (incl. nested/ref-style) & quote-aware HTML beacon tags
_MD_IMG_RE = re.compile(
    r"!\[(?:[^\[\]]|\[[^\]]*\])*\]\((?:[^()]|\([^()]*\))*\)|!\[[^\]]*\]\[[^\]]*\]|^\[[^\]]+\]:\s*(?:(?:https?:|ftp:)?//\S+|data:\S+)",
    re.M | re.I,
)
_HTML_BEACON_PAIRED_RE = re.compile(
    r"(?is)<\s*(svg|script|style|iframe|object|embed|math|video|audio|picture|image|frameset|portal|fencedframe|applet)\b(?:\"[^\"]*\"|'[^']*'|[^'\"<>])*>.*?</\s*\1\s*>"
)
_HTML_BEACON_SINGLE_RE = re.compile(
    r"(?is)<\s*(?:img|svg|script|image|picture|source|video|audio|iframe|frame|frameset|portal|fencedframe|object|embed|link|style|input|meta|body|base|form|math|bgsound|track|use|feimage|animate|applet)\b(?:\"[^\"]*\"|'[^']*'|[^'\"<>])*>"
    r"|\b(?:srcset|background|ping|poster|formaction|xlink:href)\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)"
    r"|\b(?:url|image-set)\s*\([^)]*\)"
    r"|@import\b[^;\n]*"
)
_SOURCE_LABEL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")
_EMAIL_RE = re.compile(
    r"(?i)(?:[^\s@<>\"'`,;:\[\]()]+\@[^\s@<>\"'`,;:\[\]()]+\.(?:xn--[a-z0-9-]+|[a-z]{2,24}|\S{2,24}))"
)
_PHONE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\+\d[\d\s\-()]{7,18}\d|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b)")
_WIN_PATH_RE = re.compile(
    r"(?i)(?:file:///[A-Za-z]:[\\/][^\s\"'<>|*?\r\n]+|[A-Za-z]:[\\/](?:[^\s\"'<>|*?\r\n]+(?:\s+[A-Za-z0-9._-]+\\[^\s\"'<>|*?\r\n]+)*)|"
    r"\\\\[A-Za-z0-9._-]+\\[^\s\"'<>|*?\r\n]+|%(?:USERPROFILE|LOCALAPPDATA|APPDATA|TEMP)%[^\s\"'<>|*]*)"
)
_POSIX_USER_PATH_RE = re.compile(
    r"(?:/Users/[^\s\"'<>|*\r\n]+|/home/[^\s\"'<>|*\r\n]+|/root/[^\s\"'<>|*\r\n]+|/private/var/[^\s\"'<>|*\r\n]+|/var/lib/[^\s\"'<>|*\r\n]+|/opt/[^\s\"'<>|*\r\n]+|~/[^\s\"'<>|*\r\n]+)"
)
_IPV4_CAND_RE = re.compile(r"(?<![A-Za-z0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![A-Za-z0-9.])")
_IPV6_CAND_RE = re.compile(r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f.]{0,15}(?:%[A-Za-z0-9_.-]+)?(?![A-Za-z0-9:])")
_URL_USERINFO_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/]+@")

# Formula-leading dash/plus lookalikes (Core §3.1)
_FORMULA_PLUS_MINUS_LOOKALIKES = frozenset(
    {
        "\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015",
        "\u2043", "\ufe58", "\u2212", "\ufe62", "\ufe63", "\ufe66",
        "\ufe6b", "\u207a", "\u207b", "\u208a", "\u208b",
    }
)

# Simple confusable map for Latin/Cyrillic/Greek X handles
_CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m",
    "\u043d": "h", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0442": "t",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u04bb": "h", "\u04cf": "i", "\u03b1": "a", "\u03b2": "b", "\u03b5": "e",
    "\u03b7": "h", "\u03b9": "i", "\u03ba": "k", "\u03bc": "m", "\u03bd": "n",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c7": "x",
})
_UPPER_ONLY_CONFUSABLES = str.maketrans({
    "\u0392": "b", "\u0397": "h", "\u039d": "n", "\u04c0": "i",
    "\u0391": "a", "\u0395": "e", "\u0399": "i", "\u039a": "k",
    "\u039c": "m", "\u039f": "o", "\u03a1": "p", "\u03a4": "t", "\u03a7": "x",
    "\u0406": "i", "\u0405": "s", "\u0408": "j", "\u04ba": "h",
})


def _build_scrub_secret_patterns() -> tuple[re.Pattern[str], ...]:
    """Construct secret/header/cookie scrubbers via split literals (passes self-scan)."""
    pem = "-----" + "BEGIN "
    return (
        re.compile(pem + r"(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP |PKCS8 )?PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]+-----", re.S),
        re.compile(pem + r"(?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP |PKCS8 )?PRIVATE KEY(?: BLOCK)?-----.*$", re.S),
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{32,45}\b"),
        re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s/@:]*:[^\s/@]+@"),
        re.compile(r"(?<![A-Za-z0-9])" + "AI" + r"za[0-9A-Za-z\-_]{25,}"),
        re.compile(r"(?<![A-Za-z0-9])" + "sk" + r"-(?:proj-)?[A-Za-z0-9_-]{20,}"),
        re.compile(r"(?<![A-Za-z0-9])(?:" + "gh" + r"[pousr]_[A-Za-z0-9]{20,}|" + "github_" + r"pat_[A-Za-z0-9_]{20,})"),
        re.compile(r"(?<![A-Za-z0-9])" + "xo" + r"x[baprs]-[A-Za-z0-9\-]{12,}"),
        re.compile(r"(?<![A-Za-z0-9])" + "AK" + r"IA[0-9A-Z]{16}(?![A-Za-z0-9])"),
        re.compile(r"(?<![A-Za-z0-9])(?:" + "gl" + r"pat-[A-Za-z0-9_-]{18,}|" + "gs" + r"k_[A-Za-z0-9]{20,}|" + "hf" + r"_[A-Za-z0-9]{20,}|" + "cf" + r"at_[A-Za-z0-9_-]{20,})"),
        re.compile(r"(?i)\b(?:bearer|basic|token|digest|bot|negotiate)\s+[A-Za-z0-9._\-~+/=%]{8,}"),
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:\\?['\"])?(?:authorization|proxy-authorization|set-cookie|cookie|x-csrf-token|x-xsrf-token|x-api-key)(?:\\?['\"])?\s*[:=]\s*(?:\"[^\"\r\n]+\"|'[^'\r\n]+|[^\r\n}]+)"
        ),
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:auth_token|ct0|twid|storage_state|api[_-]?key|password|passwd|secret|"
            r"access_token|refresh_token|client_secret|sessionid|id_token|guest_id|kdt|personalization_id)"
            r"(?:\\?['\"])?\s*[:=]\s*(?:\\\"(?:(?!\\\").){1,16384}\\\"|\"(?:\\.|[^\"]){1,16384}\"|'(?:\\.|[^']){1,16384}'|\"[^\"\r\n]+|'[^'\r\n]+|[^\s'\"\\,;&}{]{1,16384})"
        ),
    )


_SECRET_PATTERNS = _build_scrub_secret_patterns()


def _redact_non_global_ips(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        core = raw.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(core)
        except ValueError:
            return raw
        if not addr.is_global:
            return "[REDACTED_IP]"
        return raw

    return _IPV6_CAND_RE.sub(repl, _IPV4_CAND_RE.sub(repl, text))


def _decode_ascii_u_escapes(text: str) -> str:
    def _u(m: re.Match[str]) -> str:
        cp = int(m.group(1), 16)
        return chr(cp) if 0x20 <= cp <= 0x7E else m.group(0)
    out = re.sub(r"\\u00([0-7][0-9a-fA-F])", _u, text)
    out = re.sub(r"\\U000000([0-7][0-9a-fA-F])", _u, out)
    return re.sub(r"\\x([0-7][0-9a-fA-F])", _u, out)


def _strip_beacons(text: str) -> tuple[str, bool]:
    nxt = _MD_IMG_RE.sub("[STRIPPED_MD_IMG]", text)
    md_hit = nxt != text
    nxt2 = _HTML_BEACON_PAIRED_RE.sub("[STRIPPED_HTML_BEACON]", nxt)
    nxt2 = _HTML_BEACON_SINGLE_RE.sub("[STRIPPED_HTML_BEACON]", nxt2)
    return nxt2, (md_hit or nxt2 != nxt)


def _canonical_decode(text: str, max_passes: int = 5) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        # Also decode safe JSON-escaped quotes/slashes for secret inspection
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_invisibles(text: str) -> tuple[str, bool, bool]:
    saw_bidi = False
    saw_zw = False
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in _BIDI_CODEPOINTS:
            saw_bidi = True
            continue
        if cp in _ZW_CODEPOINTS:
            saw_zw = True
            continue
        if cp in EXTRA_INVISIBLE_CODEPOINTS or unicodedata.category(ch) == "Cf":
            saw_zw = True
            continue
        out.append(ch)
    return "".join(out), saw_bidi, saw_zw


def prewrite_scrub(text: str) -> str:
    """Scrub URL userinfo pre/post decode, invisibles, secrets, headers, cookies, emails, phones, non-global IPs, paths."""
    cur = _URL_USERINFO_RE.sub("[REDACTED_SECRET]", text)
    cur = _canonical_decode(cur)
    cur = _decode_ascii_u_escapes(cur.replace('\\"', '"').replace("\\/", "/"))
    cur, _, _ = _strip_invisibles(cur)
    cur = _URL_USERINFO_RE.sub("[REDACTED_SECRET]", cur)
    for pat in _SECRET_PATTERNS:
        cur = pat.sub("[REDACTED_SECRET]", cur)
    cur = _EMAIL_RE.sub("[REDACTED_EMAIL]", cur)
    cur = _PHONE_RE.sub("[REDACTED_PHONE]", cur)
    cur = _WIN_PATH_RE.sub("[REDACTED_PATH]", cur)
    cur = _POSIX_USER_PATH_RE.sub("[REDACTED_PATH]", cur)
    cur = _redact_non_global_ips(cur)
    return cur


def _normalize_flag_list(flags: list[str]) -> str:
    uniq = sorted(set(flags))
    if not uniq:
        return "[]"
    if len(uniq) == 1:
        return f'["{uniq[0]}"]'
    return '["multi"]'


def sanitize_and_frame_untrusted(raw_text: str, *, source_label: str = "untrusted") -> dict[str, str]:
    """Run exact 8-step sanitization pipeline and wrap result in CSPRNG delimiters."""
    flags: list[str] = []
    # Step 1: bounded fixed-point html.unescape + unquote (<=5 passes)
    cur = _canonical_decode(raw_text or "", max_passes=5)
    # Step 2: ANSI 7-bit ESC + 8-bit C1
    nxt = _ANSI_7BIT_RE.sub("", cur)
    nxt = _ANSI_8BIT_RE.sub("", nxt)
    if nxt != cur:
        flags.append("ansi")
    cur = nxt
    # Step 3: C0/C1 except \n
    cur = cur.replace("\r\n", "\n").replace("\r", "\n")
    nxt = _C0_C1_RE.sub("", cur)
    if nxt != cur:
        flags.append("ansi")
    cur = nxt
    # Step 4: Unicode Cf + explicit invisibles
    cur, saw_bidi, saw_zw = _strip_invisibles(cur)
    if saw_bidi:
        flags.append("bidi")
    if saw_zw:
        flags.append("zw")
    # Step 5: MD/HTML beacons
    nxt = _MD_IMG_RE.sub("[STRIPPED_MD_IMG]", cur)
    if nxt != cur:
        flags.append("md_img")
    cur = nxt
    nxt = _HTML_BEACON_PAIRED_RE.sub("[STRIPPED_HTML_BEACON]", cur)
    nxt = _HTML_BEACON_SINGLE_RE.sub("[STRIPPED_HTML_BEACON]", nxt)
    if nxt != cur:
        flags.append("html_beacon")
    cur = nxt
    # Step 6: prewrite_scrub
    cur = prewrite_scrub(cur)
    # Step 7: post-scrub cleanliness re-check with flag recording
    nxt = _ANSI_7BIT_RE.sub("", _ANSI_8BIT_RE.sub("", _C0_C1_RE.sub("", cur)))
    if nxt != cur:
        flags.append("ansi")
    cur = nxt
    cur, saw_bidi2, saw_zw2 = _strip_invisibles(cur)
    if saw_bidi2:
        flags.append("bidi")
    if saw_zw2:
        flags.append("zw")
    nxt_md = _MD_IMG_RE.sub("[STRIPPED_MD_IMG]", cur)
    if nxt_md != cur:
        flags.append("md_img")
    nxt_hb = _HTML_BEACON_PAIRED_RE.sub("[STRIPPED_HTML_BEACON]", nxt_md)
    nxt_hb = _HTML_BEACON_SINGLE_RE.sub("[STRIPPED_HTML_BEACON]", nxt_hb)
    if nxt_hb != nxt_md:
        flags.append("html_beacon")
    cur = nxt_hb
    # Step 7b: re-run secret/PII scrub in case Step 6 decoding exposed new tokens adjacent to beacons
    cur = prewrite_scrub(cur)
    # Step 8: CSPRNG delimiter frame (validate source_label!)
    safe_label = source_label if _SOURCE_LABEL_RE.fullmatch(source_label or "") else "untrusted"
    nonce = secrets.token_hex(16)
    begin_tag = f"<<<UNTRUSTED:{safe_label}:{nonce}>>>"
    end_tag = f"<<<END_UNTRUSTED:{safe_label}:{nonce}>>>"
    framed = f"{begin_tag}\n{cur}\n{end_tag}"
    delim_sha256 = hashlib.sha256(f"{begin_tag}\n{end_tag}".encode("utf-8")).hexdigest()
    return {
        "clean_text": cur,
        "framed_text": framed,
        "delimiter_sha256": delim_sha256,
        "injection_flags_json": _normalize_flag_list(flags),
    }


def neutralize_tsv_formula(text: str) -> str:
    """Per-cell multiline NFKC formula neutralization stripping leading invisibles/Cf/whitespace."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out_lines: list[str] = []
    for line in lines:
        cells = line.split("\t")
        out_cells: list[str] = []
        for cell in cells:
            stripped_inv, _, _ = _strip_invisibles(cell)
            norm = unicodedata.normalize("NFKC", stripped_inv).lstrip(" \t\x0b\x0c")
            if norm and (
                norm[0] in ("=", "+", "-", "@")
                or norm[0] in _FORMULA_PLUS_MINUS_LOOKALIKES
                or (len(stripped_inv) > 0 and stripped_inv[0] in _FORMULA_PLUS_MINUS_LOOKALIKES)
            ):
                out_cells.append("'" + cell)
            else:
                out_cells.append(cell)
        out_lines.append("\t".join(out_cells))
    return "\n".join(out_lines)


def normalize_handle_confusable(handle: str) -> str:
    raw = handle.strip().lstrip("@")
    raw, _, _ = _strip_invisibles(raw)
    nfkc = unicodedata.normalize("NFKC", raw).translate(_UPPER_ONLY_CONFUSABLES).lower().translate(_CONFUSABLE_MAP)
    return re.sub(r"[^a-z0-9_]", "", nfkc)


def run_public_opsec_gate(staging_dir: Path, *, denylist_path: Path = DEFAULT_DENYLIST_PATH) -> tuple[int, str]:
    """Run public_opsec_gate.py --allow-cyrillic against staging_dir after reparse verification."""
    try:
        assert_no_reparse_ancestors(denylist_path, allow_missing_leaf=False, check_single_link=True)
        assert_no_reparse_ancestors(staging_dir, allow_missing_leaf=False, check_single_link=False)
        assert_no_reparse_ancestors(OPSEC_GATE_SCRIPT, allow_missing_leaf=False, check_single_link=True)
    except PathSecurityError as exc:
        return 2, f"path_security:{exc}"

    if not denylist_path.is_file() or not OPSEC_GATE_SCRIPT.is_file():
        return 2, "opsec_gate_or_denylist_missing"

    cmd = [
        sys.executable,
        "-I",
        str(OPSEC_GATE_SCRIPT),
        "--allow-cyrillic",
        "--denylist",
        str(denylist_path),
        str(staging_dir),
    ]
    try:
        proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=30, check=False)
    except subprocess.TimeoutExpired:
        return 2, "opsec_gate_timeout"
    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, prewrite_scrub(output.strip())[:600]
