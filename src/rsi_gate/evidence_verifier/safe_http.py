"""Hardened HTTPS:443 client, RFC 9309 robots matcher, and streaming gzip/ZIP guards (spec v4.3 §3.1, §3.3)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import gzip
import http.client
import io
import ipaddress
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import ssl
import stat
import threading
import time
from typing import Callable
import urllib.parse
import zipfile
import zlib

from constants import (
    CN_MAX_COMPRESSED,
    CN_MAX_DECOMPRESSED_FILE,
    CN_RATIO_FLOOR,
    DENIED_IP_NETWORKS,
    MAX_GZIP_MEMBERS,
    MAX_REDIRECTS,
    NON_TSV_MAX_COMPRESSED,
    NON_TSV_MAX_DECOMPRESSED,
    NON_TSV_RATIO_FLOOR,
    PER_HOST_BUDGET_S,
    RATIO_LIMIT,
    ROBOTS_MAX_BYTES,
)

# Env vars that must never redirect TLS verification (proxy env vars are ignored because sockets pin directly to resolved IPs)
_FORBIDDEN_TLS_ENV = ("SSLKEYLOGFILE", "SSL_CERT_FILE", "SSL_CERT_DIR")
_BAD_RAW_URL_TOKENS = ("\t", "\r", "\n", "#", "\\", "@")
_BAD_RAW_PATH_SUBSTRS = ("%25", "..;", "%2e", "%2E", "%2f", "%2F", "%5c", "%5C", "//")


class SafeHttpError(RuntimeError):
    """Raised when SafeHttpClient blocks or fails a request."""

    def __init__(self, code: str, detail: str = "", *, http_status: int | None = None, coverage_status: str = "ERROR") -> None:
        super().__init__(f"{code}:{detail}" if detail else code)
        self.code = code
        self.detail = detail
        self.http_status = http_status
        self.coverage_status = coverage_status


@dataclass(frozen=True)
class AllowRule:
    host: str
    path_prefix: str = "/"


@dataclass
class HttpResponse:
    final_url: str
    redirect_chain_domains: list[str]
    http_status: int
    content_type: str
    body: bytes
    robots_status: str
    headers: dict[str, str]


def _is_ip_allowed(addr_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(addr_str.split("%", 1)[0])
    except ValueError:
        return False
    if not addr.is_global:
        return False
    for net in DENIED_IP_NETWORKS:
        if addr in net:
            return False
    return True


def _validate_raw_url(raw_url: str) -> tuple[str, str, str, str]:
    """Validate raw URL syntax strictly. Returns (host, path, query, normalized_url)."""
    if not raw_url or any(tok in raw_url for tok in _BAD_RAW_URL_TOKENS):
        raise SafeHttpError("parse_error", "forbidden_url_char")
    if "%" in raw_url:
        # Reject malformed percent-encoding sequences across raw URL (e.g. %GG or truncated %2)
        for idx, ch in enumerate(raw_url):
            if ch == "%":
                hx = raw_url[idx + 1 : idx + 3]
                if len(hx) != 2 or not all(c in "0123456789abcdefABCDEF" for c in hx):
                    raise SafeHttpError("parse_error", "malformed_percent_encoding")
    parts = urllib.parse.urlsplit(raw_url)
    if parts.scheme.lower() != "https":
        raise SafeHttpError("parse_error", "https_required")
    if parts.port not in (None, 443):
        raise SafeHttpError("parse_error", "port_443_only")
    if parts.username or parts.password:
        raise SafeHttpError("parse_error", "userinfo_forbidden")
    host = parts.hostname or ""
    if not host or host.endswith(".") or not host.isascii() or "%" in host:
        raise SafeHttpError("parse_error", "invalid_host")
    if ":" in host:
        # Block literal IP addresses as host to prevent SSRF bypasses
        raise SafeHttpError("parse_error", "ip_literal_host_forbidden")
    try:
        ipaddress.ip_address(host)
        raise SafeHttpError("parse_error", "ip_literal_host_forbidden")
    except ValueError:
        pass
    path = parts.path or "/"
    if not path.startswith("/"):
        raise SafeHttpError("parse_error", "invalid_path")
    if any(tok in path for tok in _BAD_RAW_PATH_SUBSTRS):
        raise SafeHttpError("parse_error", "encoded_or_double_slash_path")
    segs = path.split("/")
    for seg in segs:
        if seg in (".", ".."):
            raise SafeHttpError("parse_error", "dot_segment_in_url")
    query = parts.query or ""
    if "%25" in query:
        raise SafeHttpError("parse_error", "double_encoded_query")
    norm_url = f"https://{host.lower()}{path}" + (f"?{query}" if query else "")
    return host.lower(), path, query, norm_url


def matches_allowlist(host: str, path: str, rules: tuple[AllowRule, ...]) -> bool:
    h = host.lower()
    for rule in rules:
        if h != rule.host.lower():
            continue
        pref = rule.path_prefix or "/"
        if pref == "/":
            return True
        if path == pref or path == pref.rstrip("/"):
            return True
        norm_pref = pref if pref.endswith("/") else pref + "/"
        if path.startswith(norm_pref):
            return True
    return False


def _resolve_pinned_ips(host: str, timeout_s: float) -> list[str]:
    """Daemon-thread DNS lookup (never hangs on shutdown); fail closed if any A/AAAA is non-global."""
    q: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)

    def _worker() -> None:
        try:
            q.put((True, socket.getaddrinfo(host, 443, 0, socket.SOCK_STREAM)))
        except Exception as exc:
            q.put((False, exc))

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    try:
        ok, payload = q.get(timeout=max(0.5, timeout_s))
    except queue.Empty as exc:
        raise SafeHttpError("timeout", "dns_timeout", coverage_status="TIMEOUT") from exc
    if not ok:
        if isinstance(payload, socket.gaierror):
            raise SafeHttpError("parse_error", f"dns_error:{payload.errno}") from payload
        raise SafeHttpError("parse_error", f"dns_error:{payload}")
    infos = payload  # type: ignore[assignment]
    if not infos:
        raise SafeHttpError("parse_error", "dns_empty")
    ips: list[str] = []
    seen: set[str] = set()
    for _fam, _type, _proto, _cname, sockaddr in infos:
        ip_str = sockaddr[0]
        if "%" in ip_str:
            raise SafeHttpError("parse_error", "ipv6_zone_forbidden")
        if not _is_ip_allowed(ip_str):
            raise SafeHttpError("parse_error", "denied_ip_resolved")
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects directly to pinned IP while validating TLS cert/SNI/Host for orig_host."""

    def __init__(self, orig_host: str, pinned_ip: str, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(orig_host, 443, timeout=timeout, context=context)
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        fam = socket.AF_INET6 if ":" in self._pinned_ip else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect((self._pinned_ip, 443))
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self._orig_host)
        except Exception:
            sock.close()
            raise


def _make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


def _check_forbidden_env() -> None:
    for var in _FORBIDDEN_TLS_ENV:
        if os.environ.get(var) or os.environ.get(var.lower()):
            # Do not silently use ambient proxy/SSL env overrides; fail closed for TLS vars
            if var.startswith("SSL"):
                raise SafeHttpError("parse_error", f"forbidden_env:{var}")


def _decompress_gzip_bounded(
    raw: bytes,
    *,
    max_decompressed: int = NON_TSV_MAX_DECOMPRESSED,
    ratio_limit: int = RATIO_LIMIT,
    ratio_floor: int = NON_TSV_RATIO_FLOOR,
    max_members: int = MAX_GZIP_MEMBERS,
) -> bytes:
    """Strictly decompress gzip stream checking member count, ratio, and trailing garbage."""
    if not raw.startswith(b"\x1f\x8b"):
        raise SafeHttpError("bomb_guard", "bad_gzip_magic")
    remaining = memoryview(raw)
    out = bytearray()
    members = 0
    while len(remaining) > 0:
        if not remaining[:2].tobytes().startswith(b"\x1f\x8b"):
            raise SafeHttpError("bomb_guard", "gzip_trailing_garbage")
        members += 1
        if members > max_members:
            raise SafeHttpError("bomb_guard", "gzip_too_many_members")
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        chunk = dec.decompress(remaining, max_decompressed - len(out) + 1)
        out.extend(chunk)
        if dec.unconsumed_tail:
            raise SafeHttpError("bomb_guard", "gzip_decompressed_limit")
        tail = dec.flush()
        out.extend(tail)
        if len(out) > max_decompressed:
            raise SafeHttpError("bomb_guard", "gzip_decompressed_limit")
        if len(out) > ratio_floor and len(raw) > 0 and (len(out) / len(raw)) > ratio_limit:
            raise SafeHttpError("bomb_guard", "gzip_ratio_limit")
        if not dec.eof:
            raise SafeHttpError("bomb_guard", "gzip_truncated")
        remaining = memoryview(dec.unused_data)
    return bytes(out)


def _normalize_robots_path(path_query: str) -> str:
    """RFC 9309 §2.2.2 percent-encoding normalization for unreserved ASCII characters."""
    unreserved = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
    out: list[str] = []
    i = 0
    n = len(path_query)
    while i < n:
        if path_query[i] == "%" and i + 2 < n:
            hx = path_query[i + 1 : i + 3]
            try:
                ch = chr(int(hx, 16))
            except ValueError:
                out.append("%")
                i += 1
                continue
            if ch in unreserved:
                out.append(ch)
            else:
                out.append("%" + hx.upper())
            i += 3
        else:
            out.append(path_query[i])
            i += 1
    return "".join(out)


def _match_robots_pattern(pattern: str, path_query: str) -> bool:
    """Linear-time two-pointer RFC 9309 wildcard matcher (zero ReDoS risk)."""
    if not pattern:
        return True
    anchored_end = pattern.endswith("$")
    pat = pattern[:-1] if anchored_end else pattern
    pi = 0
    ti = 0
    star_idx = -1
    match_idx = 0
    plen = len(pat)
    tlen = len(path_query)
    while ti < tlen:
        if not anchored_end and pi == plen:
            return True
        if pi < plen and pat[pi] == "*":
            star_idx = pi
            match_idx = ti
            pi += 1
        elif pi < plen and pat[pi] == path_query[ti]:
            pi += 1
            ti += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False
    while pi < plen and pat[pi] == "*":
        pi += 1
    if pi != plen:
        return False
    if anchored_end:
        return ti == tlen
    return True


def is_robots_allowed(robots_text: str, path_query: str, user_agent: str = "live-evidence-verifier") -> bool:
    """RFC 9309 robots.txt matcher: BOM-stripped, full UTF-8 byte length, percent-normalized, linear-time."""
    clean_text = robots_text.lstrip("\ufeff")
    norm_pq = _normalize_robots_path(path_query)
    ua_l = user_agent.split("/", 1)[0].strip().lower()
    groups: list[tuple[list[str], list[tuple[str, str]]]] = []
    cur_uas: list[str] = []
    cur_rules: list[tuple[str, str]] = []
    saw_rule = False
    for raw_line in clean_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key == "user-agent":
            if saw_rule and cur_uas:
                groups.append((cur_uas, cur_rules))
                cur_uas = []
                cur_rules = []
                saw_rule = False
            cur_uas.append(val.lower())
        elif key in ("allow", "disallow"):
            saw_rule = True
            if val:
                cur_rules.append((key, _normalize_robots_path(val)))
    if cur_uas:
        groups.append((cur_uas, cur_rules))

    specific_rules: list[tuple[str, str]] = []
    star_rules: list[tuple[str, str]] = []
    best_ua_len = 0
    for uas, rules in groups:
        for ua in uas:
            if ua == "*":
                star_rules.extend(rules)
            elif ua and ua_l.startswith(ua):
                if len(ua) > best_ua_len:
                    best_ua_len = len(ua)
                    specific_rules = list(rules)
                elif len(ua) == best_ua_len:
                    specific_rules.extend(rules)
    chosen = specific_rules if specific_rules else star_rules
    best_len = -1
    best_allow = True
    for kind, pat in chosen:
        if _match_robots_pattern(pat, norm_pq):
            plen = len(pat.encode("utf-8"))
            if plen > best_len or (plen == best_len and kind == "allow"):
                best_len = plen
                best_allow = kind == "allow"
    return best_allow


class SafeHttpClient:
    """Hardened HTTPS:443 client with pinning, allowlist, robots, redirect, and bomb guards."""

    def __init__(
        self,
        *,
        user_agent: str = "live-evidence-verifier/0.1 (RO verification)",
        egress_checker: Callable[[str], tuple[bool, str | None]] | None = None,
    ) -> None:
        self.user_agent = user_agent
        self.egress_checker = egress_checker
        self._robots_cache: dict[str, str] = {}

    def _raw_request_once(
        self,
        host: str,
        path_query: str,
        *,
        deadline_mono: float,
        max_compressed: int,
        accept: str = "*/*",
        stream_to: io.BufferedWriter | None = None,
    ) -> tuple[int, dict[str, str], bytes, str]:
        _check_forbidden_env()
        rem = min(PER_HOST_BUDGET_S, deadline_mono - time.monotonic())
        if rem <= 0.2:
            raise SafeHttpError("timeout", "deadline_exhausted", coverage_status="TIMEOUT")
        ips = _resolve_pinned_ips(host, min(5.0, rem))
        rem = min(PER_HOST_BUDGET_S, deadline_mono - time.monotonic())
        if rem <= 0.2:
            raise SafeHttpError("timeout", "deadline_exhausted", coverage_status="TIMEOUT")

        ctx = _make_ssl_context()
        conn = _PinnedHTTPSConnection(host, ips[0], timeout=rem, context=ctx)
        headers = {
            "Host": host,
            "User-Agent": self.user_agent,
            "Accept": accept,
            "Accept-Encoding": "gzip, identity",
            "Connection": "close",
        }
        try:
            conn.request("GET", path_query, headers=headers)
            resp = conn.getresponse()
            # Inspect all Content-Encoding headers strictly
            ce_vals = [v.strip().lower() for v in (resp.msg.get_all("Content-Encoding") or []) if v.strip()]
            if len(ce_vals) > 1:
                raise SafeHttpError("bomb_guard", "chained_content_encoding")
            ce = ce_vals[0] if ce_vals else ""
            if ce not in ("", "identity", "gzip"):
                raise SafeHttpError("bomb_guard", f"unsupported_content_encoding:{ce}")

            hdr_map = {k.lower(): v for k, v in resp.getheaders()}
            total = 0
            buf = bytearray() if stream_to is None else None
            while True:
                rem_chunk = deadline_mono - time.monotonic()
                if rem_chunk <= 0:
                    raise SafeHttpError("timeout", "read_deadline", coverage_status="TIMEOUT")
                if conn.sock is not None:
                    conn.sock.settimeout(max(0.1, min(PER_HOST_BUDGET_S, rem_chunk)))
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_compressed:
                    raise SafeHttpError("bomb_guard", "compressed_limit_exceeded")
                if stream_to is not None:
                    stream_to.write(chunk)
                elif buf is not None:
                    buf.extend(chunk)
            body = bytes(buf) if buf is not None else b""
            return resp.status, hdr_map, body, ce
        except SafeHttpError:
            raise
        except (TimeoutError, socket.timeout) as exc:
            raise SafeHttpError("timeout", str(exc), coverage_status="TIMEOUT") from exc
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise SafeHttpError("parse_error", f"{type(exc).__name__}:{exc}") from exc
        finally:
            conn.close()

    def _check_robots(self, host: str, path_query: str, *, deadline_mono: float) -> str:
        if host not in self._robots_cache:
            # Handle same-origin redirects (<=3) for robots.txt
            cur_url = f"https://{host}/robots.txt"
            status = 0
            body = b""
            ce = ""
            for _ in range(MAX_REDIRECTS + 1):
                r_host, r_path, r_query, _ = _validate_raw_url(cur_url)
                if r_host != host:
                    raise SafeHttpError("robots_denied", "robots_cross_origin_redirect", coverage_status="BLOCKED_ROBOTS")
                pq = r_path + (f"?{r_query}" if r_query else "")
                status, hdrs, body, ce = self._raw_request_once(
                    host, pq, deadline_mono=deadline_mono, max_compressed=ROBOTS_MAX_BYTES, accept="text/plain"
                )
                if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                    cur_url = urllib.parse.urljoin(cur_url, hdrs["location"])
                    continue
                break
            if status in (429,) or 500 <= status <= 599:
                raise SafeHttpError("robots_denied", f"robots_http_{status}", http_status=status, coverage_status="BLOCKED_ROBOTS")
            if status == 404:
                self._robots_cache[host] = ""
            elif status == 200:
                if ce == "gzip":
                    body = _decompress_gzip_bounded(body, max_decompressed=ROBOTS_MAX_BYTES)
                elif ce == "" and body.startswith(b"\x1f\x8b"):
                    raise SafeHttpError("bomb_guard", "unexpected_gzip_magic")
                self._robots_cache[host] = body.decode("utf-8-sig", errors="replace")
            else:
                # Fail-closed on unexpected 401/403/other statuses
                raise SafeHttpError("robots_denied", f"robots_http_{status}", http_status=status, coverage_status="BLOCKED_ROBOTS")

        text = self._robots_cache[host]
        if text and not is_robots_allowed(text, path_query, user_agent=self.user_agent):
            raise SafeHttpError("robots_denied", "disallowed_by_robots", coverage_status="BLOCKED_ROBOTS")
        return "ALLOWED"

    def get(
        self,
        url: str,
        *,
        allowlist: tuple[AllowRule, ...],
        deadline_mono: float,
        check_robots: bool = True,
        accept: str = "*/*",
        max_compressed: int = NON_TSV_MAX_COMPRESSED,
        max_decompressed: int = NON_TSV_MAX_DECOMPRESSED,
    ) -> HttpResponse:
        cur_url = url
        redirects: list[str] = []
        robots_status = "NA"
        for hop in range(MAX_REDIRECTS + 1):
            host, path, query, norm_url = _validate_raw_url(cur_url)
            if self.egress_checker is not None:
                allowed, reason = self.egress_checker(host)
                if not allowed:
                    raise SafeHttpError(reason or "egress_disabled_pre_dns", host, coverage_status="BLOCKED_EGRESS_POLICY")
            if not matches_allowlist(host, path, allowlist):
                raise SafeHttpError("parse_error", f"host_or_path_not_allowlisted:{host}{path}")
            pq = path + (f"?{query}" if query else "")
            if check_robots:
                robots_status = self._check_robots(host, pq, deadline_mono=deadline_mono)
            status, hdrs, raw, ce = self._raw_request_once(
                host, pq, deadline_mono=deadline_mono, max_compressed=max_compressed, accept=accept
            )
            if status in (301, 302, 303, 307, 308):
                loc = hdrs.get("location")
                if not loc or hop >= MAX_REDIRECTS:
                    raise SafeHttpError("parse_error", "redirect_limit_or_missing_location", http_status=status)
                redirects.append(host)
                cur_url = urllib.parse.urljoin(norm_url, loc)
                continue

            if ce == "gzip" and raw:
                body = _decompress_gzip_bounded(raw, max_decompressed=max_decompressed)
            elif ce == "" and raw.startswith(b"\x1f\x8b"):
                raise SafeHttpError("bomb_guard", "unexpected_gzip_magic")
            else:
                if len(raw) > max_decompressed:
                    raise SafeHttpError("bomb_guard", "body_limit_exceeded")
                body = raw
            return HttpResponse(
                final_url=norm_url,
                redirect_chain_domains=redirects,
                http_status=status,
                content_type=hdrs.get("content-type", ""),
                body=body,
                robots_status=robots_status,
                headers=hdrs,
            )
        raise SafeHttpError("parse_error", "redirect_loop")

    def stream_download_to_file(
        self,
        url: str,
        dest_path: str,
        *,
        allowlist: tuple[AllowRule, ...],
        deadline_mono: float,
        max_compressed: int = CN_MAX_COMPRESSED,
    ) -> tuple[int, dict[str, str], str]:
        host, path, query, norm_url = _validate_raw_url(url)
        if self.egress_checker is not None:
            allowed, reason = self.egress_checker(host)
            if not allowed:
                raise SafeHttpError(reason or "egress_disabled_pre_dns", host, coverage_status="BLOCKED_EGRESS_POLICY")
        if not matches_allowlist(host, path, allowlist):
            raise SafeHttpError("parse_error", f"stream_not_allowlisted:{host}{path}")
        pq = path + (f"?{query}" if query else "")
        self._check_robots(host, pq, deadline_mono=deadline_mono)
        from win_paths import (
            assert_no_reparse_ancestors,
            hold_parent_dir_no_delete,
            open_verified_new_write_stream,
            validate_path_syntax,
        )
        dest = assert_no_reparse_ancestors(
            Path(validate_path_syntax(dest_path)), allow_missing_leaf=True, check_single_link=True, expect_dir=False
        )
        tmp_path = dest.parent / f".{dest.name}.{secrets.token_hex(8)}.part"
        try:
            with hold_parent_dir_no_delete(dest.parent):
                with open_verified_new_write_stream(tmp_path) as fh:
                    status, hdrs, _, ce = self._raw_request_once(
                        host, pq, deadline_mono=deadline_mono, max_compressed=max_compressed, stream_to=fh  # type: ignore[arg-type]
                    )
                if ce == "gzip":
                    raise SafeHttpError("bomb_guard", "unexpected_content_encoding_on_archive")
                if status in (301, 302, 303, 307, 308):
                    raise SafeHttpError("parse_error", "stream_redirect_forbidden", http_status=status)
                if status != 200:
                    tmp_path.unlink(missing_ok=True)
                    return status, hdrs, norm_url
                assert_no_reparse_ancestors(dest, allow_missing_leaf=True, check_single_link=True, expect_dir=False)
                os.replace(tmp_path, dest)
                return status, hdrs, norm_url
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise


def iter_single_entry_zip_lines(
    zip_path: str,
    *,
    max_compressed: int = CN_MAX_COMPRESSED,
    max_decompressed: int = CN_MAX_DECOMPRESSED_FILE,
    ratio_limit: int = RATIO_LIMIT,
    ratio_floor: int = CN_RATIO_FLOOR,
    line_max_bytes: int = 65536,
    expected_ext: str = ".tsv",
) -> deque[bytes] | object:
    """Generator yielding lines from a strictly verified single-entry ZIP file (handle-bound via Win32/O_NOFOLLOW)."""
    from win_paths import open_verified_read_stream
    with open_verified_read_stream(zip_path) as (fh, actual_size):
        if actual_size <= 0 or actual_size > max_compressed:
            raise SafeHttpError("bomb_guard", f"zip_actual_size_exceeded:{actual_size}")
        with zipfile.ZipFile(fh, "r") as zf:  # type: ignore[arg-type]
            infos = zf.infolist()
            if len(infos) != 1:
                raise SafeHttpError("bomb_guard", f"zip_entries_must_be_1:{len(infos)}")
            info = infos[0]
            if info.flag_bits & 0x1:
                raise SafeHttpError("bomb_guard", "zip_encrypted_forbidden")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise SafeHttpError("bomb_guard", f"zip_bad_compress_type:{info.compress_type}")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise SafeHttpError("bomb_guard", "zip_symlink_entry_forbidden")
            name = info.filename
            if any(ord(ch) < 0x20 for ch in name) or "/" in name or "\\" in name or ".." in name or ":" in name or name.startswith("."):
                raise SafeHttpError("bomb_guard", "zip_entry_traversal")
            if expected_ext and not name.lower().endswith(expected_ext):
                raise SafeHttpError("bomb_guard", "zip_entry_bad_extension")
            if info.compress_size > max_compressed or info.file_size > max_decompressed:
                raise SafeHttpError("bomb_guard", "zip_declared_size_exceeded")
            # Never trust a forged inflated compress_size larger than actual archive bytes!
            eff_comp = max(1, min(info.compress_size, actual_size)) if info.compress_size > 0 else max(1, actual_size)

            decomp_read = 0
            carry = b""
            with zf.open(info, "r") as member:
                while True:
                    chunk = member.read(65536)
                    if not chunk:
                        break
                    decomp_read += len(chunk)
                    if decomp_read > max_decompressed:
                        raise SafeHttpError("bomb_guard", "zip_decompressed_limit")
                    if decomp_read > ratio_floor and (decomp_read / eff_comp) > ratio_limit:
                        raise SafeHttpError("bomb_guard", "zip_ratio_limit")
                    data = carry + chunk
                    parts = data.split(b"\n")
                    carry = parts.pop()
                    if len(carry) > line_max_bytes:
                        raise SafeHttpError("bomb_guard", "zip_line_too_long")
                    for line in parts:
                        if len(line) > line_max_bytes:
                            raise SafeHttpError("bomb_guard", "zip_line_too_long")
                        yield line
            if carry:
                if len(carry) > line_max_bytes:
                    raise SafeHttpError("bomb_guard", "zip_line_too_long")
                yield carry
