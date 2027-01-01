"""Adapters for Stage 1 live/replay verification (spec v4.3 §3.1, §3.2, Appendix D.1)."""

from __future__ import annotations

import datetime
import hashlib
import re
import time
from typing import Any
import urllib.parse

from constants import (
    CONFIG_DIR,
    GDELT_FAST_MAX_REQ,
    GDELT_FULL_BUDGET_S,
    GDELT_FULL_MAX_REQ,
    GDELT_LANG_BY_SCRIPT,
    GDELT_MIN_STEP_S,
    GDELT_UNSUPPORTED_LANGS,
)
from egress import PolicyConfig, check_egress_allowed, load_strict_config
from parsers import SafeParseError, format_utc_iso, parse_html_safe, parse_rss_atom_strict, parse_timestamp_utc
from safe_http import AllowRule, SafeHttpClient, SafeHttpError
from sanitize import normalize_handle_confusable, sanitize_and_frame_untrusted
from strict_json import StrictJsonError, loads_strict

OEMBED_ALLOWLIST = (
    AllowRule(host="publish.twitter.com", path_prefix="/oembed"),
    AllowRule(host="publish.x.com", path_prefix="/oembed"),
)
WHO_ALLOWLIST = (AllowRule(host="www.who.int", path_prefix="/api/news/diseaseoutbreaknews"),)
ECDC_ALLOWLIST = (AllowRule(host="www.ecdc.europa.eu", path_prefix="/en/taxonomy/term/1505/feed"),)
AFRICACDC_ALLOWLIST = (
    AllowRule(host="africacdc.org", path_prefix="/feed/"),
    AllowRule(host="africacdc.org", path_prefix="/news-item/feed/"),
)
GDELT_ALLOWLIST = (AllowRule(host="api.gdeltproject.org", path_prefix="/api/v2/doc/doc"),)

_X_HANDLE_RE = re.compile(r"https?://(?:twitter|x)\.com/([A-Za-z0-9_]{1,15})", re.I)

_MULTI_LABEL_PUBLIC_SUFFIXES = frozenset({
    "gov.cn", "com.cn", "net.cn", "org.cn", "edu.cn",
    "gov.kz", "org.kz", "edu.kz", "com.kz",
    "gov.kg", "gov.tj", "gov.uz",
    "gov.uk", "co.uk", "org.uk", "ac.uk",
    "gov.au", "com.au", "org.au", "edu.au",
    "gov.in", "co.in", "nic.in", "gov.ua", "com.ua", "org.ua",
    "gov.ru", "gov.by", "gov.tr", "com.tr",
    "co.jp", "go.jp", "or.jp", "gov.br", "com.br", "gob.mx",
})


def _extract_etld1(host: str) -> str:
    h = host.lower().strip(".")
    if not h or "." not in h:
        return h
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_LABEL_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _parse_injection_flags(raw_flags: Any) -> list[str]:
    if isinstance(raw_flags, list):
        return [str(x) for x in raw_flags]
    if not isinstance(raw_flags, str) or not raw_flags or raw_flags == "[]":
        return []
    try:
        parsed = loads_strict(raw_flags.encode("utf-8"), max_bytes=4096)
        if isinstance(parsed, list):
            return [str(x) for x in parsed]
    except StrictJsonError:
        pass
    return [raw_flags]


def _incident_cluster_id(title: str, summary: str, pub_dt: datetime.datetime | None, fallback: str) -> str:
    blob = f"{title} {summary}".lower()
    if "mers" in blob and ("china" in blob or "urumqi" in blob):
        ym = pub_dt.strftime("%Y%m") if pub_dt is not None else "undated"
        return f"mers_china_{ym}"
    return fallback


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _map_http_block_status(http_status: int) -> tuple[str, str | None]:
    if http_status == 429:
        return "RATE_LIMITED", "rate_limited"
    if http_status == 401:
        return "BLOCKED_AUTH", None
    if http_status == 403:
        return "BLOCKED_AUTH", "WAF_403"
    if http_status == 402:
        return "BLOCKED_PAYWALL", None
    if http_status == 404:
        return "DELETED_OR_NOT_FOUND", None
    return "ERROR", "parse_error"


def load_locale_pack(pack_path: Any = None) -> dict[str, Any]:
    target = pack_path if pack_path is not None else (CONFIG_DIR / "locale_packs.json")
    data = load_strict_config(target, allowed_roots=(CONFIG_DIR,))
    if not isinstance(data, dict) or not isinstance(data.get("required_scripts"), list):
        raise RuntimeError("locale_pack_invalid")
    return data


def load_official_registries() -> list[dict[str, Any]]:
    data = load_strict_config(CONFIG_DIR / "official_registries.json", allowed_roots=(CONFIG_DIR,))
    regs = data.get("registries") if isinstance(data, dict) else None
    if not isinstance(regs, list) or not regs:
        raise RuntimeError("official_registries_invalid")
    return regs


def build_gdelt_en_query(locale_pack: dict[str, Any], user_terms: str = "", sourcelang: str | None = None) -> str:
    """Build GDELT DOC 2.0 EN query (implicit space AND, no literal 'AND', quoted hyphens)."""
    en_locs = locale_pack.get("location_terms", {}).get("en-Latn", [])
    en_evs = locale_pack.get("event_terms", {}).get("en-Latn", [])

    def _fmt(term: str) -> str:
        t = term.strip()
        if "-" in t or " " in t:
            return f'"{t}"'
        return t

    loc_part = "(" + " OR ".join(_fmt(t) for t in en_locs if len(t.strip()) >= 3) + ")" if en_locs else ""
    ev_items = [_fmt(t) for t in en_evs if len(t.strip()) >= 3]
    if user_terms.strip():
        for tok in user_terms.split():
            if len(tok) >= 3 and tok.upper() not in ("AND", "OR", "NOT") and tok.isascii():
                ev_items.append(_fmt(tok))
    ev_part = "(" + " OR ".join(dict.fromkeys(ev_items)) + ")" if ev_items else ""
    parts = [p for p in (loc_part, ev_part) if p]
    if sourcelang:
        parts.append(f"sourcelang:{sourcelang}")
    return " ".join(parts)


def fetch_x_oembed(
    client: SafeHttpClient,
    tweet_url: str,
    *,
    deadline_mono: float,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    t0 = time.monotonic()
    q = urllib.parse.urlencode({"url": tweet_url, "omit_script": "true"})
    url = f"https://publish.twitter.com/oembed?{q}"
    try:
        resp = client.get(url, allowlist=OEMBED_ALLOWLIST, deadline_mono=deadline_mono, check_robots=True)
        elapsed = int((time.monotonic() - t0) * 1000)
        if resp.http_status != 200:
            st, ec = _map_http_block_status(resp.http_status)
            return {
                "adapter": "x_oembed",
                "source_tier": None,
                "status": st,
                "status_detail": None,
                "oembed_partial_context": True,
                "elapsed_ms": elapsed,
                "http_status": resp.http_status,
                "robots_status": resp.robots_status,
                "content_sha256": None,
                "delimiter_sha256": None,
                "injection_flags": [],
                "error_code": ec,
            }, None
        data = loads_strict(resp.body)
        framed = sanitize_and_frame_untrusted(str(data.get("html", "")), source_label="x_oembed")
        ev = {
            "evidence_id": "ev-x-oembed-1",
            "adapter": "x_oembed",
            "adapter_tier": 0,
            "source_tier": None,
            "source_url": url,
            "final_url": resp.final_url,
            "redirect_chain_domains": resp.redirect_chain_domains,
            "canonical_etld1": "x.com",
            "language": "en",
            "source_timezone": "UTC",
            "published_at_utc": None,
            "fetched_at_utc": format_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
            "snapshot_lag_seconds": 0,
            "http_status": resp.http_status,
            "content_type": resp.content_type,
            "robots_status": resp.robots_status,
            "egress_check_passed": 1,
            "coverage_status": "OBSERVED_LIVE",
            "status_detail": "PARTIAL_OEMBED",
            "error_code": None,
            "content_sha256": _sha256_hex(resp.body),
            "delimiter_sha256": framed["delimiter_sha256"],
            "injection_flags": framed["injection_flags_json"],
            "excerpt": framed["framed_text"][:4000],
            "cluster_id": "x_oembed_target",
        }
        return {
            "adapter": "x_oembed",
            "source_tier": None,
            "status": "OBSERVED_LIVE",
            "status_detail": "PARTIAL_OEMBED",
            "oembed_partial_context": True,
            "elapsed_ms": elapsed,
            "http_status": resp.http_status,
            "robots_status": resp.robots_status,
            "content_sha256": ev["content_sha256"],
            "delimiter_sha256": ev["delimiter_sha256"],
            "injection_flags": _parse_injection_flags(ev["injection_flags"]),
            "error_code": None,
        }, ev
    except (SafeHttpError, StrictJsonError) as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        return {
            "adapter": "x_oembed",
            "source_tier": None,
            "status": exc.coverage_status if isinstance(exc, SafeHttpError) else "ERROR",
            "status_detail": None,
            "oembed_partial_context": True,
            "elapsed_ms": elapsed,
            "http_status": exc.http_status if isinstance(exc, SafeHttpError) else None,
            "robots_status": "NA",
            "content_sha256": None,
            "delimiter_sha256": None,
            "injection_flags": [],
            "error_code": exc.code if isinstance(exc, SafeHttpError) else "parse_error",
        }, None


def fetch_official_registry(
    client: SafeHttpClient,
    registry: dict[str, Any],
    observed_handle: str,
    *,
    deadline_mono: float,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
    t0 = time.monotonic()
    reg_url = str(registry["url"])
    reg_host = str(registry["host"])
    reg_prefix = str(registry["path_prefix"])
    expected_handle = str(registry["expected_official_handle"])
    norm_obs = normalize_handle_confusable(observed_handle)
    norm_exp = normalize_handle_confusable(expected_handle)
    allow = (AllowRule(host=reg_host, path_prefix=reg_prefix),)

    impersonation: dict[str, Any] = {
        "claimed_entity": registry.get("entity"),
        "observed_handle": f"@{observed_handle.lstrip('@')}" if observed_handle else None,
        "normalized_confusable": norm_obs,
        "official_handle": f"@{expected_handle}",
        "classification": "UNKNOWN_UNOBSERVED",
        "registry_source": f"{reg_host}{reg_prefix}",
        "registry_complete": False,
        "oembed_evidence_ref": "ev-x-oembed-1",
        "reciprocal_official_link": "UNKNOWN_UNOBSERVED",
        "account_created_utc": None,
        "parody_label": "UNKNOWN_UNOBSERVED",
        "checkmark_type": "UNKNOWN_UNOBSERVED",
        "checkmark_source": "not_exposed_by_oembed",
        "expected_checkmark_type": registry.get("expected_checkmark_type", "grey_government"),
    }
    try:
        resp = client.get(reg_url, allowlist=allow, deadline_mono=deadline_mono, check_robots=True)
        elapsed = int((time.monotonic() - t0) * 1000)
        if resp.http_status != 200:
            st, ec = _map_http_block_status(resp.http_status)
            return {
                "adapter": "registry_fetch",
                "source_tier": 1,
                "host": reg_host,
                "status": st,
                "status_detail": None,
                "elapsed_ms": elapsed,
                "http_status": resp.http_status,
                "robots_status": resp.robots_status,
                "content_sha256": None,
                "delimiter_sha256": None,
                "injection_flags": [],
                "error_code": ec,
            }, None, impersonation

        html_res = parse_html_safe(resp.body)
        found_handles = {normalize_handle_confusable(m) for m in _X_HANDLE_RE.findall(resp.body.decode("utf-8", errors="replace"))}
        registry_complete = norm_exp in found_handles
        impersonation["registry_complete"] = registry_complete
        if registry_complete and norm_obs:
            impersonation["classification"] = "OFFICIAL_LISTED" if norm_obs in found_handles else "UNOFFICIAL_NOT_LISTED"
        framed = sanitize_and_frame_untrusted(html_res.text[:4000], source_label="official_registry")
        reg_slug = re.sub(r"[^a-z0-9._-]", "_", reg_host.lower())
        ev_id = f"ev-reg-{reg_slug}"
        etld1 = _extract_etld1(reg_host)
        ev = {
            "evidence_id": ev_id,
            "adapter": "registry_fetch",
            "adapter_tier": 1,
            "source_tier": 1,
            "source_url": reg_url,
            "final_url": resp.final_url,
            "redirect_chain_domains": resp.redirect_chain_domains,
            "canonical_etld1": etld1,
            "language": "en",
            "source_timezone": "UTC",
            "published_at_utc": None,
            "fetched_at_utc": format_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
            "snapshot_lag_seconds": 0,
            "http_status": resp.http_status,
            "content_type": resp.content_type,
            "robots_status": resp.robots_status,
            "egress_check_passed": 1,
            "coverage_status": "OBSERVED_LIVE",
            "status_detail": None,
            "error_code": None,
            "content_sha256": _sha256_hex(resp.body),
            "delimiter_sha256": framed["delimiter_sha256"],
            "injection_flags": framed["injection_flags_json"],
            "excerpt": framed["framed_text"][:4000],
            "cluster_id": f"registry_{reg_slug}",
            "upstream_root": f"registry_{reg_slug}",
        }
        return {
            "adapter": "registry_fetch",
            "source_tier": 1,
            "host": reg_host,
            "status": "OBSERVED_LIVE",
            "status_detail": None,
            "elapsed_ms": elapsed,
            "http_status": resp.http_status,
            "robots_status": resp.robots_status,
            "content_sha256": ev["content_sha256"],
            "delimiter_sha256": ev["delimiter_sha256"],
            "injection_flags": _parse_injection_flags(ev["injection_flags"]),
            "error_code": None,
        }, ev, impersonation
    except SafeHttpError as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        return {
            "adapter": "registry_fetch",
            "source_tier": 1,
            "host": reg_host,
            "status": exc.coverage_status,
            "status_detail": None,
            "elapsed_ms": elapsed,
            "http_status": exc.http_status,
            "robots_status": "NA",
            "content_sha256": None,
            "delimiter_sha256": None,
            "injection_flags": [],
            "error_code": exc.code,
        }, None, impersonation


def fetch_who_don(client: SafeHttpClient, *, deadline_mono: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    t0 = time.monotonic()
    url = "https://www.who.int/api/news/diseaseoutbreaknews?$top=10&$orderby=PublicationDate%20desc"
    try:
        resp = client.get(url, allowlist=WHO_ALLOWLIST, deadline_mono=deadline_mono, check_robots=True)
        elapsed = int((time.monotonic() - t0) * 1000)
        if resp.http_status != 200:
            st, ec = _map_http_block_status(resp.http_status)
            return {
                "adapter": "who_don_json",
                "source_tier": 1,
                "host": "www.who.int",
                "status": st,
                "status_detail": None,
                "elapsed_ms": elapsed,
                "http_status": resp.http_status,
                "robots_status": resp.robots_status,
                "content_sha256": None,
                "delimiter_sha256": None,
                "injection_flags": [],
                "error_code": ec,
            }, []
        data = loads_strict(resp.body)
        items = data.get("value", []) if isinstance(data, dict) else []
        ev_list: list[dict[str, Any]] = []
        raw_sha = _sha256_hex(resp.body)
        last_delim = None
        for idx, it in enumerate(items[:10]):
            title = str(it.get("Title", ""))
            summary = str(it.get("Overview", "") or it.get("Summary", ""))
            pub_raw = str(it.get("PublicationDate", ""))
            pub_dt, src_tz = parse_timestamp_utc(pub_raw, default_tz="Europe/Zurich")
            framed = sanitize_and_frame_untrusted(f"{title}\n{summary}", source_label="who_don")
            last_delim = framed["delimiter_sha256"]
            cid = _incident_cluster_id(title, summary, pub_dt, f"who_don_{idx + 1}")
            ev_list.append({
                "evidence_id": f"ev-who-don-{idx + 1}",
                "adapter": "who_don_json",
                "adapter_tier": 1,
                "source_tier": 1,
                "source_url": url,
                "final_url": resp.final_url,
                "redirect_chain_domains": resp.redirect_chain_domains,
                "canonical_etld1": "who.int",
                "language": "en",
                "source_timezone": src_tz,
                "published_at_utc": format_utc_iso(pub_dt) if pub_dt else None,
                "fetched_at_utc": format_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
                "snapshot_lag_seconds": 0,
                "http_status": resp.http_status,
                "content_type": resp.content_type,
                "robots_status": resp.robots_status,
                "egress_check_passed": 1,
                "coverage_status": "OBSERVED_LIVE",
                "status_detail": None,
                "error_code": None,
                "content_sha256": raw_sha,
                "delimiter_sha256": framed["delimiter_sha256"],
                "injection_flags": framed["injection_flags_json"],
                "excerpt": framed["framed_text"][:4000],
                "title": title,
                "cluster_id": cid,
                "upstream_root": cid,
            })
        return {
            "adapter": "who_don_json",
            "source_tier": 1,
            "host": "www.who.int",
            "status": "OBSERVED_LIVE",
            "status_detail": None,
            "elapsed_ms": elapsed,
            "http_status": resp.http_status,
            "robots_status": resp.robots_status,
            "content_sha256": raw_sha,
            "delimiter_sha256": last_delim,
            "injection_flags": [],
            "error_code": None,
        }, ev_list
    except (SafeHttpError, StrictJsonError) as exc:
        elapsed = int((time.monotonic() - t0) * 1000)
        return {
            "adapter": "who_don_json",
            "source_tier": 1,
            "host": "www.who.int",
            "status": exc.coverage_status if isinstance(exc, SafeHttpError) else "ERROR",
            "status_detail": None,
            "elapsed_ms": elapsed,
            "http_status": exc.http_status if isinstance(exc, SafeHttpError) else None,
            "robots_status": "NA",
            "content_sha256": None,
            "delimiter_sha256": None,
            "injection_flags": [],
            "error_code": exc.code if isinstance(exc, SafeHttpError) else "parse_error",
        }, []


def fetch_ecdc_and_africa_cdc(client: SafeHttpClient, *, deadline_mono: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    t0 = time.monotonic()
    ev_list: list[dict[str, Any]] = []
    statuses: list[str] = []
    first_sha = None
    first_delim = None
    first_http = None
    first_rob = "NA"
    last_err = None

    for label, url, allow, tz_name, etld1 in (
        ("ecdc", "https://www.ecdc.europa.eu/en/taxonomy/term/1505/feed", ECDC_ALLOWLIST, "Europe/Stockholm", "ecdc.europa.eu"),
        ("africacdc", "https://africacdc.org/feed/", AFRICACDC_ALLOWLIST, "Africa/Addis_Ababa", "africacdc.org"),
    ):
        try:
            resp = client.get(url, allowlist=allow, deadline_mono=deadline_mono, check_robots=True)
            if first_http is None:
                first_http = resp.http_status
                first_rob = resp.robots_status
            if resp.http_status != 200:
                st, ec = _map_http_block_status(resp.http_status)
                statuses.append(st)
                last_err = ec
                continue
            items = parse_rss_atom_strict(resp.body, max_items=10)
            sha = _sha256_hex(resp.body)
            if first_sha is None:
                first_sha = sha
            statuses.append("OBSERVED_LIVE")
            for idx, it in enumerate(items[:5]):
                pub_dt, src_tz = parse_timestamp_utc(it.published_raw, default_tz=tz_name)
                framed = sanitize_and_frame_untrusted(f"{it.title}\n{it.summary}", source_label=label)
                if first_delim is None:
                    first_delim = framed["delimiter_sha256"]
                cid = _incident_cluster_id(it.title, it.summary, pub_dt, f"{label}_{idx + 1}")
                ev_list.append({
                    "evidence_id": f"ev-{label}-{idx + 1}",
                    "adapter": "ecdc_africa_cdc",
                    "adapter_tier": 1,
                    "source_tier": 1,
                    "source_url": url,
                    "final_url": resp.final_url,
                    "redirect_chain_domains": resp.redirect_chain_domains,
                    "canonical_etld1": etld1,
                    "language": "en",
                    "source_timezone": src_tz,
                    "published_at_utc": format_utc_iso(pub_dt) if pub_dt else None,
                    "fetched_at_utc": format_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
                    "snapshot_lag_seconds": 0,
                    "http_status": resp.http_status,
                    "content_type": resp.content_type,
                    "robots_status": resp.robots_status,
                    "egress_check_passed": 1,
                    "coverage_status": "OBSERVED_LIVE",
                    "status_detail": None,
                    "error_code": None,
                    "content_sha256": sha,
                    "delimiter_sha256": framed["delimiter_sha256"],
                    "injection_flags": framed["injection_flags_json"],
                    "excerpt": framed["framed_text"][:4000],
                    "title": it.title,
                    "cluster_id": cid,
                    "upstream_root": cid,
                })
        except SafeHttpError as exc:
            statuses.append(exc.coverage_status)
            last_err = exc.code
        except SafeParseError as exc:
            statuses.append("ERROR")
            last_err = "xxe_guard" if "xxe_guard" in str(exc) else "parse_error"
        except Exception:
            statuses.append("ERROR")
            last_err = "parse_error"

    elapsed = int((time.monotonic() - t0) * 1000)
    if statuses and all(s == "OBSERVED_LIVE" for s in statuses):
        overall = "OBSERVED_LIVE"
    elif "OBSERVED_LIVE" in statuses:
        overall = "PARTIAL_COVERAGE"
    else:
        overall = statuses[0] if statuses else "ERROR"
    return {
        "adapter": "ecdc_africa_cdc",
        "source_tier": 1,
        "host": "www.ecdc.europa.eu",
        "status": overall,
        "status_detail": None,
        "elapsed_ms": elapsed,
        "http_status": first_http,
        "robots_status": first_rob,
        "content_sha256": first_sha,
        "delimiter_sha256": first_delim,
        "injection_flags": [],
        "error_code": None if overall == "OBSERVED_LIVE" else last_err,
    }, ev_list


def fetch_gdelt_doc2(
    client: SafeHttpClient,
    locale_pack: dict[str, Any],
    policy: PolicyConfig,
    *,
    mode: str,
    egress_profile: str,
    user_terms: str,
    deadline_mono: float,
    public_direct_go_valid: bool = False,
    vpn_verified_ok: bool = False,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """GDELT DOC 2.0 EN-only query + sourcelang filter; honors pre-DNS egress policy and 5s spacing."""
    scripts = locale_pack.get("required_scripts", [])
    is_sensitive_pack = bool(locale_pack.get("region_sensitive_egress", False))
    allowed, block_reason = check_egress_allowed(
        egress_profile=egress_profile,
        host="api.gdeltproject.org",
        policy=policy,
        is_topic_query=True,
        is_sensitive_region_pack=is_sensitive_pack,
        public_direct_go_valid=public_direct_go_valid,
        vpn_verified_ok=vpn_verified_ok,
    )
    if not allowed:
        per_script = {
            s: {"queried": False, "terms_dropped": [], "hits": 0, "status": "BLOCKED_EGRESS_POLICY", "status_detail": None}
            for s in scripts
        }
        return {
            "adapter": "gdelt_doc2",
            "source_tier": 2,
            "status": "BLOCKED_EGRESS_POLICY",
            "status_detail": None,
            "elapsed_ms": 0,
            "http_status": None,
            "robots_status": "NA",
            "error_code": block_reason or "egress_disabled_pre_dns",
        }, per_script, []

    t0 = time.monotonic()
    gdelt_deadline = min(deadline_mono, t0 + GDELT_FULL_BUDGET_S)
    max_req = GDELT_FAST_MAX_REQ if mode == "fast" else GDELT_FULL_MAX_REQ
    target_langs: list[tuple[str, str | None]] = [("en-Latn", None)]
    if mode != "fast":
        target_langs.extend([("zh-Hans", "zho"), ("ru-Cyrl", "rus"), ("kk-Cyrl", "kaz")])
    target_langs = target_langs[:max_req]

    per_script: dict[str, dict[str, Any]] = {}
    for s in scripts:
        glang = GDELT_LANG_BY_SCRIPT.get(s)
        if glang in GDELT_UNSUPPORTED_LANGS:
            per_script[s] = {"queried": False, "terms_dropped": [], "hits": 0, "status": "OPTIONAL_UNCONFIGURED", "status_detail": None}
        else:
            per_script[s] = {"queried": False, "terms_dropped": [], "hits": 0, "status": "SKIPPED_INSUFFICIENT_SAMPLE", "status_detail": None}

    ev_list: list[dict[str, Any]] = []
    any_ok = False
    any_err: str | None = None
    last_http = None
    for idx, (script, slang) in enumerate(target_langs):
        if idx > 0:
            rem = gdelt_deadline - time.monotonic()
            if rem <= GDELT_MIN_STEP_S + 1.0:
                break
            time.sleep(GDELT_MIN_STEP_S)
        q = build_gdelt_en_query(locale_pack, user_terms=user_terms, sourcelang=slang)
        params = urllib.parse.urlencode({"query": q, "mode": "artlist", "format": "json", "maxrecords": "10", "timespan": "14d"})
        url = f"https://api.gdeltproject.org/api/v2/doc/doc?{params}"
        try:
            resp = client.get(url, allowlist=GDELT_ALLOWLIST, deadline_mono=gdelt_deadline, check_robots=True)
            last_http = resp.http_status
            if resp.http_status != 200:
                st, ec = _map_http_block_status(resp.http_status)
                per_script[script] = {"queried": True, "terms_dropped": [], "hits": 0, "status": st, "status_detail": None}
                any_err = ec or any_err
                continue
            data = loads_strict(resp.body)
            articles = data.get("articles", []) if isinstance(data, dict) else []
            any_ok = True
            per_script[script] = {
                "queried": True,
                "terms_dropped": [],
                "hits": len(articles),
                "status": "OBSERVED_LIVE",
                "status_detail": "OBSERVED_EMPTY_IN_WINDOW" if not articles else None,
            }
            sha = _sha256_hex(resp.body)
            for a_i, art in enumerate(articles[:5]):
                framed = sanitize_and_frame_untrusted(str(art.get("title", "")), source_label="gdelt_doc2")
                ev_list.append({
                    "evidence_id": f"ev-gdelt-{script}-{a_i + 1}",
                    "adapter": "gdelt_doc2",
                    "adapter_tier": 2,
                    "source_tier": 2,
                    "source_url": str(art.get("url", "")) or url,
                    "final_url": resp.final_url,
                    "redirect_chain_domains": resp.redirect_chain_domains,
                    "canonical_etld1": str(art.get("domain", "gdeltproject.org")),
                    "language": slang or "eng",
                    "source_timezone": "UTC",
                    "published_at_utc": None,
                    "fetched_at_utc": format_utc_iso(datetime.datetime.now(datetime.timezone.utc)),
                    "snapshot_lag_seconds": 0,
                    "http_status": resp.http_status,
                    "content_type": resp.content_type,
                    "robots_status": resp.robots_status,
                    "egress_check_passed": 1,
                    "coverage_status": "OBSERVED_LIVE",
                    "status_detail": None,
                    "error_code": None,
                    "content_sha256": sha,
                    "delimiter_sha256": framed["delimiter_sha256"],
                    "injection_flags": framed["injection_flags_json"],
                    "excerpt": framed["framed_text"][:1000],
                    "cluster_id": str(art.get("domain", f"gdelt_{idx}_{a_i}")),
                })
        except (SafeHttpError, StrictJsonError) as exc:
            st = exc.coverage_status if isinstance(exc, SafeHttpError) else "ERROR"
            per_script[script] = {"queried": True, "terms_dropped": [], "hits": 0, "status": st, "status_detail": None}
            any_err = exc.code if isinstance(exc, SafeHttpError) else "parse_error"

    elapsed = int((time.monotonic() - t0) * 1000)
    if any_ok:
        status = "OBSERVED_LIVE"
        err_out = None
    else:
        seen_statuses = [v.get("status") for v in per_script.values() if v.get("queried")]
        prio = ("RATE_LIMITED", "BLOCKED_ROBOTS", "BLOCKED_AUTH", "BLOCKED_CHALLENGE", "TIMEOUT", "ERROR")
        status = next((p for p in prio if p in seen_statuses), "ERROR")
        err_out = "rate_limited" if status == "RATE_LIMITED" else ("robots_denied" if status == "BLOCKED_ROBOTS" else ("timeout" if status == "TIMEOUT" else any_err))
    detail = "OBSERVED_EMPTY_IN_WINDOW" if (any_ok and not ev_list) else None
    return {
        "adapter": "gdelt_doc2",
        "source_tier": 2,
        "status": status,
        "status_detail": detail,
        "elapsed_ms": elapsed,
        "http_status": last_http,
        "robots_status": "ALLOWED" if any_ok else "NA",
        "error_code": err_out,
    }, per_script, ev_list


def evaluate_regional_hosts_pre_dns(
    hosts_cfg: list[dict[str, Any]],
    policy: PolicyConfig,
    *,
    adapter_name: str,
    source_tier: int,
    egress_profile: str,
    is_sensitive_pack: bool,
    public_direct_go_valid: bool = False,
    vpn_verified_ok: bool = False,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    failed: list[dict[str, str]] = []
    for entry in hosts_cfg:
        h = str(entry.get("host", ""))
        ok, _reason = check_egress_allowed(
            egress_profile=egress_profile,
            host=h,
            policy=policy,
            is_topic_query=True,
            is_sensitive_region_pack=is_sensitive_pack,
            public_direct_go_valid=public_direct_go_valid,
            vpn_verified_ok=vpn_verified_ok,
        )
        if not ok:
            failed.append({"source": h, "status": "BLOCKED_EGRESS_POLICY"})
        else:
            # Stage 1 keeps direct regional crawling disabled without verified VPN/GO fixtures
            failed.append({"source": h, "status": "OPTIONAL_UNCONFIGURED"})
    status = "BLOCKED_EGRESS_POLICY" if any(f["status"] == "BLOCKED_EGRESS_POLICY" for f in failed) else "OPTIONAL_UNCONFIGURED"
    err = "egress_disabled_pre_dns" if status == "BLOCKED_EGRESS_POLICY" else "disabled_by_default"
    return {
        "adapter": adapter_name,
        "source_tier": source_tier,
        "status": status,
        "status_detail": None,
        "elapsed_ms": 0,
        "http_status": None,
        "robots_status": "NA",
        "error_code": err,
    }, failed
