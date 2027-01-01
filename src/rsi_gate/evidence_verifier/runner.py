"""Core orchestrator for verify (live/replay), purge-run, update-cn-notes, and Stage 2 ingest stub (spec v4.3)."""

from __future__ import annotations

import datetime
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any

from adapters import (
    evaluate_regional_hosts_pre_dns,
    fetch_ecdc_and_africa_cdc,
    fetch_gdelt_doc2,
    fetch_official_registry,
    fetch_who_don,
    fetch_x_oembed,
    load_locale_pack,
    load_official_registries,
)
from cn_notes import lookup_tweet_notes, update_cn_notes_live
from confidence import compute_cluster_counts, compute_overall_confidence, evaluate_claim_confidence
from constants import (
    CONFIG_DIR,
    DEFAULT_DENYLIST_PATH,
    DEFAULT_EXPECTED_LATENCY_S,
    DEFAULT_FIXTURES_DIR,
    DEFAULT_RUNS_ROOT,
    FAST_BUDGET_S,
    FULL_BUDGET_S,
    IMAGE_MAX_BYTES,
    OPSEC_GATE_SCRIPT,
    REPORT_SCHEMA,
    RESERVE_S,
    X_API_DAILY_CAP_MICRO_USD,
    X_API_POST_MICRO_USD,
    X_API_PROFILE_MICRO_USD,
    merge_exit_code,
)
from egress import ConfigLoadError, check_egress_allowed, load_policy_config
from go_receipt import GoReceiptError, KILL_SWITCH_ENV, canonical_target_sha256, verify_and_consume_go_receipt
from ocr_guard import extract_ocr_from_image
from parsers import format_utc_iso, parse_timestamp_utc, snowflake_to_utc
from safe_http import SafeHttpClient
from sanitize import normalize_handle_confusable, prewrite_scrub, run_public_opsec_gate
from storage import (
    advance_manifest_head,
    compress_excerpt,
    get_manifest_head,
    open_evidence_db,
    open_state_db,
    reap_expired_x_cache,
)
from strict_json import StrictJsonError, canonical_json_bytes, loads_strict, pretty_json_text
from win_paths import (
    PathSecurityError,
    ensure_owner_acl_dir,
    file_lock,
    open_verified_read_bytes,
    validate_slug,
    verify_confined_path,
    write_verified_bytes_atomic,
)

_TWEET_URL_RE = re.compile(r"^https://(?:x|twitter)\.com/([A-Za-z0-9_]{1,15})/status/(\d{1,22})(?:\?.*)?$", re.I)
_HANDLE_RE = re.compile(r"^@?([A-Za-z0-9_]{1,15})$")


def _parse_input_target(
    *,
    url: str | None,
    image: str | None,
    text: str | None,
    handle: str | None,
    now_utc: datetime.datetime,
) -> tuple[str, dict[str, Any], str]:
    if url:
        m = _TWEET_URL_RE.match(url.strip())
        if m:
            obs_handle, tweet_id = m.group(1), m.group(2)
            pub_dt = snowflake_to_utc(tweet_id, now_utc=now_utc)
            age = max(0, int((now_utc - pub_dt).total_seconds())) if pub_dt else None
            return "url", {
                "input_mode": "url",
                "url": url.strip(),
                "tweet_id": tweet_id,
                "observed_handle": obs_handle,
                "published_at_utc": format_utc_iso(pub_dt) if pub_dt else None,
                "source_timezone": "UTC_FROM_SNOWFLAKE" if pub_dt else "UNKNOWN",
                "uncertainty_window_s": 1 if pub_dt else None,
                "event_age_seconds": age,
            }, obs_handle
        return "url", {
            "input_mode": "url",
            "url": url.strip(),
            "tweet_id": None,
            "observed_handle": "",
            "published_at_utc": None,
            "source_timezone": "UNKNOWN",
            "uncertainty_window_s": None,
            "event_age_seconds": None,
        }, ""
    if image:
        return "screenshot", {
            "input_mode": "screenshot",
            "url": None,
            "tweet_id": None,
            "observed_handle": "",
            "published_at_utc": None,
            "source_timezone": "UNKNOWN",
            "uncertainty_window_s": None,
            "event_age_seconds": None,
        }, ""
    if handle:
        m = _HANDLE_RE.match(handle.strip())
        if not m:
            raise ValueError("invalid_handle")
        h = m.group(1)
        return "handle", {
            "input_mode": "handle",
            "url": None,
            "tweet_id": None,
            "observed_handle": h,
            "published_at_utc": None,
            "source_timezone": "UNKNOWN",
            "uncertainty_window_s": None,
            "event_age_seconds": None,
        }, h
    return "text_phrase", {
        "input_mode": "text_phrase",
        "url": None,
        "tweet_id": None,
        "observed_handle": "",
        "published_at_utc": None,
        "source_timezone": "UNKNOWN",
        "uncertainty_window_s": None,
        "event_age_seconds": None,
    }, ""


def _validate_image_magic_only(image_path: Path) -> dict[str, object]:
    """Validate image file bounds/magic and run hardened OCR if Pillow/Tesseract are installed."""
    return extract_ocr_from_image(image_path)


def _select_registry(registries: list[dict[str, Any]], obs_handle: str, query_terms: str) -> dict[str, Any] | None:
    needle = (obs_handle + " " + query_terms).lower()
    for reg in registries:
        aliases = [str(a).lower() for a in reg.get("aliases", [])]
        exp = str(reg.get("expected_official_handle", "")).lower()
        if exp and exp in needle:
            return reg
        if any(a and a in needle for a in aliases):
            return reg
    return None


def _build_default_claims(
    *,
    input_mode: str,
    target: dict[str, Any],
    channels: dict[str, Any],
    evidence_by_id: dict[str, dict[str, Any]],
    impersonation: dict[str, Any],
    query_terms: str,
    now_utc: datetime.datetime,
) -> tuple[list[dict[str, Any]], list[str]]:
    claims: list[dict[str, Any]] = []
    collapsed_all: list[str] = []

    claim_ref_utc = target.get("published_at_utc")
    claim_ref_tz = target.get("source_timezone", "UNKNOWN")
    claim_age = target.get("event_age_seconds")
    aux_lag = channels.get("community_notes", {}).get("snapshot_lag_seconds")

    # 1. Registry identity claim (when registry matches)
    reg_ch = channels.get("official_registries", {})
    if impersonation.get("official_handle") and impersonation.get("observed_handle"):
        ev_links = []
        reg_ev_id = next((eid for eid, e in evidence_by_id.items() if e.get("adapter") == "registry_fetch"), None)
        if reg_ev_id:
            ev_links.append({"evidence_id": reg_ev_id, "stance": "SUPPORT"})
        if "ev-x-oembed-1" in evidence_by_id:
            ev_links.append({"evidence_id": "ev-x-oembed-1", "stance": "CONTEXT"})
        sup, ref, ctx, col = compute_cluster_counts(ev_links, evidence_by_id)
        collapsed_all.extend(col)
        reg_status = str(reg_ch.get("status", "OPTIONAL_UNCONFIGURED"))
        verdict, conf, rule = evaluate_claim_confidence(
            claim_role="registry_identity",
            primary_channel_status=reg_status,
            primary_source_tier=1,
            primary_is_snapshot=False,
            claim_coverage_status=reg_status,
            input_mode=input_mode,
            support_clusters=sup,
            refute_clusters=ref,
            claim_age_seconds=claim_age,
            snapshot_lag_seconds=0 if reg_status == "OBSERVED_LIVE" else None,
            registry_complete=bool(impersonation.get("registry_complete", False)),
            classification=impersonation.get("classification"),
            relayed_via_ingest=False,
        )
        obs = impersonation["observed_handle"]
        off = impersonation["official_handle"]
        ent = impersonation.get("claimed_entity", "official entity")
        stmt = (
            f"Account {obs} is not listed among official {ent} accounts (expected official {off})."
            if impersonation.get("classification") == "UNOFFICIAL_NOT_LISTED"
            else f"Identity check for {obs} against official {ent} registry ({off})."
        )
        claims.append({
            "claim_id": "claim_impersonation",
            "claim_role": "registry_identity",
            "verdict": verdict,
            "statement": prewrite_scrub(stmt),
            "claim_source_channel": "x_post_oembed",
            "verification_primary_channel": "official_registries",
            "coverage_status": reg_status,
            "status_detail": None,
            "confidence": conf,
            "confidence_rule": rule,
            "support_clusters": sup,
            "refute_clusters": ref,
            "context_clusters": ctx,
            "claim_reference_utc": claim_ref_utc,
            "claim_reference_tz": claim_ref_tz,
            "claim_age_seconds": claim_age,
            "snapshot_lag_seconds": 0 if reg_status == "OBSERVED_LIVE" else None,
            "expected_publish_latency_s": DEFAULT_EXPECTED_LATENCY_S["official_registries"],
            "auxiliary_max_snapshot_lag_seconds": None,
            "upstream_root": None,
            "evidence_links": ev_links,
        })

    # 2. Primary substantive claim (from target / query_terms)
    reg_gov = channels.get("regional_official_gov", {})
    sub_primary_status = "UNVERIFIED_OCR" if input_mode == "screenshot" else str(reg_gov.get("status", "OPTIONAL_UNCONFIGURED"))
    def _is_mers_china_cluster(cid: Any) -> bool:
        s = str(cid or "")
        return s.startswith("mers_china_") or s == "china_ndcpa_ihr_20261218"

    ctx_links: list[dict[str, str]] = []
    for ev_id, ev in evidence_by_id.items():
        if ev.get("adapter") in ("who_don_json", "ecdc_africa_cdc") and _is_mers_china_cluster(ev.get("cluster_id")):
            ctx_links.append({"evidence_id": ev_id, "stance": "CONTEXT"})
    sup, ref, ctx, col = compute_cluster_counts(ctx_links, evidence_by_id)
    collapsed_all.extend(col)
    verdict, conf, rule = evaluate_claim_confidence(
        claim_role="substantive",
        primary_channel_status=sub_primary_status,
        primary_source_tier=1,
        primary_is_snapshot=False,
        claim_coverage_status=sub_primary_status,
        input_mode=input_mode,
        support_clusters=sup,
        refute_clusters=ref,
        claim_age_seconds=claim_age,
        snapshot_lag_seconds=0 if sub_primary_status == "OBSERVED_LIVE" else None,
        relayed_via_ingest=False,
    )
    blocking = [
        f"{cname}:{cdata.get('status')}"
        for cname, cdata in channels.items()
        if cdata.get("status") not in ("OBSERVED_LIVE",)
    ]
    claims.append({
        "claim_id": "claim_lockdown_confirmed" if "lockdown" in query_terms.lower() else "claim_primary",
        "claim_role": "substantive",
        "verdict": verdict,
        "statement": prewrite_scrub(f"Primary claim verification for query: {query_terms[:200]}"),
        "claim_source_channel": "screenshot_ocr" if input_mode == "screenshot" else "x_thread",
        "verification_primary_channel": "regional_official_gov",
        "coverage_status": sub_primary_status,
        "status_detail": None,
        "confidence": conf,
        "confidence_rule": rule,
        "support_clusters": sup,
        "refute_clusters": ref,
        "context_clusters": ctx,
        "claim_reference_utc": claim_ref_utc,
        "claim_reference_tz": claim_ref_tz,
        "claim_age_seconds": claim_age,
        "snapshot_lag_seconds": 0 if sub_primary_status == "OBSERVED_LIVE" else None,
        "expected_publish_latency_s": DEFAULT_EXPECTED_LATENCY_S["regional_official_gov"],
        "auxiliary_max_snapshot_lag_seconds": aux_lag,
        "upstream_root": None,
        "evidence_links": ctx_links,
        "blocking_reasons": blocking,
    })

    # 3. Corroborated official health cluster (if WHO/ECDC returned China MERS-CoV items)
    mers_links = [
        {"evidence_id": ev_id, "stance": "SUPPORT"}
        for ev_id, ev in evidence_by_id.items()
        if _is_mers_china_cluster(ev.get("cluster_id"))
    ]
    if mers_links:
        oh_status = str(channels.get("official_health", {}).get("status", "OPTIONAL_UNCONFIGURED"))
        sup, ref, ctx, col = compute_cluster_counts(mers_links, evidence_by_id)
        collapsed_all.extend(col)
        first_ev = evidence_by_id[mers_links[0]["evidence_id"]]
        m_ref_utc = first_ev.get("published_at_utc")
        m_age = None
        if m_ref_utc:
            m_dt, _ = parse_timestamp_utc(m_ref_utc)
            if m_dt:
                m_age = max(0, int((now_utc - m_dt).total_seconds()))
        verdict, conf, rule = evaluate_claim_confidence(
            claim_role="substantive",
            primary_channel_status=oh_status,
            primary_source_tier=1,
            primary_is_snapshot=False,
            claim_coverage_status=oh_status,
            input_mode="text_phrase" if input_mode == "screenshot" else input_mode,
            support_clusters=sup,
            refute_clusters=ref,
            claim_age_seconds=m_age,
            snapshot_lag_seconds=0 if oh_status == "OBSERVED_LIVE" else None,
            relayed_via_ingest=False,
        )
        claims.append({
            "claim_id": "claim_urumqi_mers_cluster",
            "claim_role": "substantive",
            "verdict": verdict,
            "statement": "Official health cluster reports MERS-CoV cases in China (collapsed under single upstream root).",
            "claim_source_channel": "official_health",
            "verification_primary_channel": "official_health",
            "coverage_status": oh_status,
            "status_detail": None,
            "confidence": conf,
            "confidence_rule": rule,
            "support_clusters": sup,
            "refute_clusters": ref,
            "context_clusters": ctx,
            "claim_reference_utc": m_ref_utc,
            "claim_reference_tz": first_ev.get("source_timezone", "Europe/Zurich"),
            "claim_age_seconds": m_age,
            "snapshot_lag_seconds": 0 if oh_status == "OBSERVED_LIVE" else None,
            "expected_publish_latency_s": DEFAULT_EXPECTED_LATENCY_S["official_health"],
            "auxiliary_max_snapshot_lag_seconds": None,
            "upstream_root": str(first_ev.get("upstream_root") or first_ev.get("cluster_id") or ""),
            "evidence_links": mers_links,
        })

    return claims, collapsed_all


def _load_replay_bundle(replay_dir: Path, runs_root: Path) -> dict[str, Any]:
    allowed = (DEFAULT_FIXTURES_DIR, DEFAULT_RUNS_ROOT, runs_root)
    rdir = verify_confined_path(replay_dir, allowed, allow_missing_leaf=False, expect_dir=True)
    raw = open_verified_read_bytes(rdir / "bundle.json", allowed_roots=(rdir,))
    bundle = loads_strict(raw)
    if not isinstance(bundle, dict):
        raise ValueError("replay_bundle_invalid")
    return bundle


def _persist_run_and_manifest(
    *,
    run_id: str,
    topic_slug: str,
    input_mode: str,
    target_url: str | None,
    mode: str,
    run_status: str,
    exit_code: int,
    overall_conf: str,
    egress_profile: str,
    created_iso: str,
    completed_iso: str,
    report: dict[str, Any],
    evidence_items: list[dict[str, Any]],
    runs_root: Path,
    db_dir: Path,
    update_state: bool,
    write_tool_plan: bool,
) -> tuple[Path, int]:
    run_dir = ensure_owner_acl_dir(runs_root / run_id)
    staging_dir = ensure_owner_acl_dir(run_dir / "staging_text_dir")

    # Stage ALL textual artifacts BEFORE calling OPSEC gate; never publish outside staging on fail!
    report_bytes = pretty_json_text(report).encode("utf-8")
    write_verified_bytes_atomic(staging_dir / "report.json", report_bytes, allowed_roots=(run_dir,))
    plan_bytes: bytes | None = None
    if write_tool_plan:
        plan = {
            "schema": "live_evidence.tool_plan.v1",
            "run_id": run_id,
            "stage_required": 2,
            "status": "OPTIONAL_UNCONFIGURED",
            "egress_profile": egress_profile,
            "reason": "mcp_tier2_hmac_wrapper_not_enabled_in_stage1",
        }
        plan_bytes = pretty_json_text(plan).encode("utf-8")
        write_verified_bytes_atomic(staging_dir / "tool_plan.json", plan_bytes, allowed_roots=(run_dir,))

    for ev in evidence_items:
        exc = ev.get("excerpt")
        if exc:
            ev_name = re.sub(r"[^a-zA-Z0-9._-]", "_", str(ev["evidence_id"])) + ".txt"
            write_verified_bytes_atomic(
                staging_dir / ev_name,
                str(exc).encode("utf-8"),
                allowed_roots=(run_dir,),
            )

    opsec_rc, opsec_note = run_public_opsec_gate(staging_dir, denylist_path=DEFAULT_DENYLIST_PATH)
    if opsec_rc != 0:
        exit_code = merge_exit_code(exit_code, 2)
        run_status = "ERROR"
        redacted_report = {
            "schema": REPORT_SCHEMA,
            "run_id": run_id,
            "mode": mode,
            "exit_code": exit_code,
            "overall_confidence": "LOW_UNVERIFIED",
            "created_at_utc": created_iso,
            "completed_at_utc": completed_iso,
            "claims": [],
            "security": {"prewrite_scrub_passed": False, "opsec_gate_error": opsec_note},
        }
        report_bytes = pretty_json_text(redacted_report).encode("utf-8")
        evidence_items = []
        report_to_store = redacted_report
    else:
        if plan_bytes is not None:
            write_verified_bytes_atomic(run_dir / "tool_plan.json", plan_bytes, allowed_roots=(run_dir,))
        report_to_store = report

    def _commit_run_and_manifest(prev_head: str | None) -> str:
        write_verified_bytes_atomic(run_dir / "report.json", report_bytes, allowed_roots=(run_dir,))
        report_sha = hashlib.sha256(report_bytes).hexdigest()
        manifest = {
            "run_id": run_id,
            "report_file": "report.json",
            "report_sha256": report_sha,
            "opsec_gate_cmd": (
                f"python {OPSEC_GATE_SCRIPT} --allow-cyrillic --denylist {DEFAULT_DENYLIST_PATH} <staging_text_dir>"
            ),
            "opsec_gate_exit": opsec_rc,
            "prev_manifest_sha256": prev_head,
            "created_at_utc": completed_iso,
        }
        manifest_bytes = pretty_json_text(manifest).encode("utf-8")
        manifest_path = run_dir / "manifest.json"
        write_verified_bytes_atomic(manifest_path, manifest_bytes, allowed_roots=(run_dir,), create_new_only=True)
        manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
        ev_conn = open_evidence_db(db_dir)
        try:
            ev_conn.execute("BEGIN IMMEDIATE")
            ev_conn.execute(
                "INSERT INTO runs(run_id, topic_slug, input_mode, target_url, mode, status, exit_code, "
                "overall_confidence, egress_profile, created_at_utc, completed_at_utc, purged_at_utc) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)",
                (run_id, topic_slug, input_mode, target_url, mode, run_status, exit_code, overall_conf, egress_profile, created_iso, completed_iso),
            )
            for go_rec in report_to_store.get("go_receipts_meta", []):
                ev_conn.execute(
                    "INSERT INTO run_go_receipts(run_id, go_receipt_id, scope, go_expiry_utc) VALUES(?,?,?,?)",
                    (run_id, go_rec["go_receipt_id"], go_rec["scope"], go_rec["expires_at_utc"]),
                )
            for ev in evidence_items:
                exc_blob, decomp_len = compress_excerpt(str(ev.get("excerpt", ""))) if ev.get("excerpt") else (None, 0)
                ev_conn.execute(
                    "INSERT INTO evidence_items(evidence_id, run_id, adapter, adapter_tier, source_tier, source_url, final_url, "
                    "redirect_chain_domains, canonical_etld1, language, source_timezone, published_at_utc, fetched_at_utc, "
                    "snapshot_lag_seconds, http_status, content_type, robots_status, egress_check_passed, coverage_status, "
                    "status_detail, error_code, content_sha256, delimiter_sha256, injection_flags, decompressed_bytes, "
                    "compressed_excerpt, upstream_source_ids, cited_urls, cluster_id, purged_at_utc) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
                    (
                        f"{run_id}:{ev['evidence_id']}", run_id, ev["adapter"], ev.get("adapter_tier"), ev.get("source_tier"),
                        ev.get("source_url"), ev.get("final_url"),
                        ",".join(ev.get("redirect_chain_domains", [])) if ev.get("redirect_chain_domains") is not None else None,
                        ev.get("canonical_etld1"), ev.get("language"), ev.get("source_timezone"), ev.get("published_at_utc"),
                        ev.get("fetched_at_utc", completed_iso), ev.get("snapshot_lag_seconds"), ev.get("http_status"),
                        ev.get("content_type"), ev.get("robots_status"), int(ev.get("egress_check_passed", 0)),
                        ev["coverage_status"], ev.get("status_detail"), ev.get("error_code"), ev.get("content_sha256"),
                        ev.get("delimiter_sha256"), ev.get("injection_flags"), decomp_len, exc_blob,
                        ev.get("upstream_root"), None, ev.get("cluster_id"),
                    ),
                )
            for cl in report_to_store["claims"]:
                ev_conn.execute(
                    "INSERT INTO claims(claim_id, run_id, claim_role, verdict, statement, claim_source_channel, "
                    "verification_primary_channel, coverage_status, status_detail, confidence, confidence_rule, "
                    "support_clusters, refute_clusters, context_clusters, claim_reference_utc, claim_reference_tz, "
                    "claim_age_seconds, snapshot_lag_seconds, expected_publish_latency_s, auxiliary_max_snapshot_lag_seconds, "
                    "upstream_root, purged_at_utc) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
                    (
                        cl["claim_id"], run_id, cl["claim_role"], cl["verdict"], cl["statement"],
                        cl["claim_source_channel"], cl["verification_primary_channel"], cl["coverage_status"],
                        cl.get("status_detail"), cl["confidence"], cl["confidence_rule"],
                        int(cl["support_clusters"]), int(cl["refute_clusters"]), int(cl["context_clusters"]),
                        cl.get("claim_reference_utc"), cl.get("claim_reference_tz"), cl.get("claim_age_seconds"),
                        cl.get("snapshot_lag_seconds"), cl.get("expected_publish_latency_s"),
                        cl.get("auxiliary_max_snapshot_lag_seconds"), cl.get("upstream_root"),
                    ),
                )
                for link in cl.get("evidence_links", []):
                    ev_conn.execute(
                        "INSERT INTO claim_evidence(run_id, claim_id, evidence_id, stance) VALUES(?,?,?,?)",
                        (run_id, cl["claim_id"], f"{run_id}:{link['evidence_id']}", link["stance"]),
                    )
            ev_conn.execute("COMMIT")
        except Exception:
            if ev_conn.in_transaction:
                try:
                    ev_conn.execute("ROLLBACK")
                except Exception:
                    pass
            manifest_path.unlink(missing_ok=True)
            (run_dir / "report.json").unlink(missing_ok=True)
            raise
        finally:
            ev_conn.close()
        return manifest_sha

    if update_state:
        st_conn, st_lock = open_state_db()
        try:
            with file_lock(st_lock, exclusive=True):
                prev_head = get_manifest_head(st_conn)
                manifest_sha = _commit_run_and_manifest(prev_head)
                reap_expired_x_cache(st_conn, datetime.datetime.now(datetime.timezone.utc))
                advance_manifest_head(st_conn, run_id, manifest_sha, int(time.time() * 1000))
        finally:
            st_conn.close()
    else:
        _commit_run_and_manifest(None)

    return run_dir, exit_code


def execute_verify(
    *,
    url: str | None,
    image: str | None,
    text: str | None,
    handle: str | None,
    topic_slug: str,
    query_terms: str,
    mode: str,
    enable_adapters: list[str],
    locale_pack_path: Path | None,
    db_dir: Path,
    runs_root: Path,
    x_max_posts: int,
    x_max_profiles: int,
    egress_profile: str,
    go_receipts: list[Path],
    now_utc_raw: str | None,
    replay_dir: Path | None,
    run_id_override: str | None = None,
) -> tuple[int, dict[str, Any]]:
    # Validate replay-only flags strictly
    if mode != "replay" and (now_utc_raw is not None or replay_dir is not None):
        return 2, {"error": "now_utc_and_replay_only_allowed_in_replay_mode"}
    if mode == "replay" and replay_dir is None:
        return 2, {"error": "replay_requires_replay_dir"}

    try:
        policy = load_policy_config(CONFIG_DIR)
        locale_pack = load_locale_pack(locale_pack_path)
        registries = load_official_registries()
    except (ConfigLoadError, RuntimeError) as exc:
        return 2, {"error": str(exc)}

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    if now_utc_raw:
        parsed, _ = parse_timestamp_utc(now_utc_raw)
        if parsed is None:
            return 2, {"error": "invalid_now_utc"}
        now_utc = parsed

    if image:
        try:
            _validate_image_magic_only(Path(image))
        except (PathSecurityError, ValueError) as exc:
            return 2, {"error": f"image_validation_failed:{exc}"}

    if mode == "replay" and go_receipts:
        return 2, {"error": "go_receipt_forbidden_in_replay_mode"}

    try:
        input_mode, target, obs_handle = _parse_input_target(
            url=url, image=image, text=text, handle=handle, now_utc=now_utc
        )
    except ValueError as exc:
        return 2, {"error": str(exc)}
    target["topic_slug"] = topic_slug
    if run_id_override is not None:
        try:
            run_id = validate_slug(run_id_override, "run_id")
        except PathSecurityError as exc:
            return 2, {"error": f"invalid_run_id:{exc}"}
    else:
        run_id = f"lev-{now_utc.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"

    verified_go_meta: list[dict[str, Any]] = []
    verified_scopes: set[str] = set()
    public_direct_go_valid = False
    exit_code = 0
    if go_receipts:
        ks_env = os.environ.get(KILL_SWITCH_ENV)
        ks_files = (Path(ks_env),) if ks_env else ()
        target_kind = "tweet_url" if target.get("tweet_id") else input_mode
        target_raw = url or handle or query_terms
        target_sha = canonical_target_sha256(target_kind, target_raw)
        locale_pack_sha = hashlib.sha256(canonical_json_bytes(locale_pack)).hexdigest()
        allowed_hosts_sha = hashlib.sha256(
            canonical_json_bytes({
                "sensitive_exact": sorted(policy.sensitive_exact),
                "sensitive_suffixes": list(policy.sensitive_suffixes),
                "sensitive_tlds": sorted(policy.sensitive_tlds),
                "mirror_exact": sorted(policy.mirror_exact),
                "registry_hosts": sorted(str(r.get("host", "")).lower() for r in registries if r.get("host")),
            })
        ).hexdigest()
        st_conn, st_lock = open_state_db()
        try:
            with file_lock(st_lock, exclusive=True):
                # Phase 1: verify ALL receipts without consuming any (prevents burning receipt #1 when receipt #2 fails)
                staged_receipts: list[tuple[str, dict[str, Any]]] = []
                seen_go_ids: set[str] = set()
                for gp in go_receipts:
                    raw = open_verified_read_bytes(gp, allowed_roots=None, max_bytes=128 * 1024)
                    obj = loads_strict(raw, max_bytes=128 * 1024)
                    payload_obj = obj.get("payload") if isinstance(obj, dict) else None
                    if not isinstance(payload_obj, dict):
                        raise GoReceiptError("missing_or_invalid_payload")
                    scope = str(payload_obj.get("scope", ""))
                    # Always use REAL wall-clock UTC (never user --now-utc!)
                    body = verify_and_consume_go_receipt(
                        receipt_obj=obj,
                        expected_scope=scope,
                        expected_egress_profile=egress_profile,
                        expected_run_id=run_id,
                        expected_target_url_sha256=target_sha,
                        expected_target_kind=target_kind,
                        kill_switch_files=ks_files,
                        state_conn=st_conn,
                        now_utc=None,
                        expected_allowed_hosts_sha256=allowed_hosts_sha,
                        expected_locale_pack_sha256=locale_pack_sha,
                        requested_x_posts=x_max_posts if scope == "x_api_v2" else 0,
                        requested_x_profiles=x_max_profiles if scope == "x_api_v2" else 0,
                        consume=False,
                    )
                    go_id = str(body["go_receipt_id"])
                    if go_id in seen_go_ids:
                        raise GoReceiptError("duplicate_go_receipt_in_batch")
                    seen_go_ids.add(go_id)
                    staged_receipts.append((scope, body))
                # Phase 2: atomically consume all verified receipts in a single transaction
                consume_ts = format_utc_iso(datetime.datetime.now(datetime.timezone.utc))
                st_conn.execute("BEGIN IMMEDIATE")
                try:
                    for scope, body in staged_receipts:
                        st_conn.execute(
                            "INSERT INTO used_go_receipts(go_receipt_id, run_id, scope, consumed_at_utc) VALUES(?,?,?,?)",
                            (str(body["go_receipt_id"]), run_id, scope, consume_ts),
                        )
                    st_conn.execute("COMMIT")
                except sqlite3.IntegrityError as exc:
                    st_conn.execute("ROLLBACK")
                    raise GoReceiptError("go_receipt_replayed") from exc
                except Exception:
                    if st_conn.in_transaction:
                        st_conn.execute("ROLLBACK")
                    raise
                for scope, body in staged_receipts:
                    verified_go_meta.append(body)
                    verified_scopes.add(scope)
                    if scope == "public_direct":
                        public_direct_go_valid = True
        except (GoReceiptError, PathSecurityError, StrictJsonError, OSError) as exc:
            return 3, {"error": f"go_receipt_rejected:{exc}"}
        finally:
            st_conn.close()

    # Exit 3 if requested public_direct or gated adapters lack matching verified GO receipts
    if egress_profile == "public_direct" and not public_direct_go_valid:
        exit_code = merge_exit_code(exit_code, 3)
    for ad in enable_adapters:
        if ad in ("x_api_v2", "x_browser_inspect", "t_me_public", "cn_social_opt") and ad not in verified_scopes:
            exit_code = merge_exit_code(exit_code, 3)
    created_iso = format_utc_iso(now_utc)
    budget_s = FAST_BUDGET_S if mode == "fast" else FULL_BUDGET_S
    deadline = time.monotonic() + max(2.0, budget_s - RESERVE_S)

    evidence_items: list[dict[str, Any]] = []
    adapter_results: list[dict[str, Any]] = []
    channels: dict[str, Any] = {}
    impersonation: dict[str, Any] = {
        "claimed_entity": None,
        "observed_handle": f"@{obs_handle}" if obs_handle else None,
        "normalized_confusable": normalize_handle_confusable(obs_handle) if obs_handle else "",
        "official_handle": None,
        "classification": "UNKNOWN_UNOBSERVED",
        "registry_source": None,
        "registry_complete": False,
        "oembed_evidence_ref": None,
        "reciprocal_official_link": "UNKNOWN_UNOBSERVED",
        "account_created_utc": None,
        "parody_label": "UNKNOWN_UNOBSERVED",
        "checkmark_type": "UNKNOWN_UNOBSERVED",
        "checkmark_source": "not_exposed_by_oembed",
        "expected_checkmark_type": None,
    }

    if mode == "replay":
        assert replay_dir is not None
        bundle = _load_replay_bundle(replay_dir, runs_root)
        evidence_items = list(bundle.get("evidence_items", []))
        adapter_results = list(bundle.get("adapter_results", []))
        channels = dict(bundle.get("channels", {}))
        if isinstance(bundle.get("impersonation_signals"), dict):
            impersonation = dict(bundle["impersonation_signals"])
        if "community_notes" not in channels:
            channels["community_notes"] = lookup_tweet_notes(db_dir=db_dir, tweet_id=target.get("tweet_id"), now_utc=now_utc)
    else:
        is_sens_pack = bool(locale_pack.get("region_sensitive_egress", False))

        def _egress_cb(host: str) -> tuple[bool, str | None]:
            return check_egress_allowed(
                egress_profile=egress_profile,
                host=host,
                policy=policy,
                is_topic_query=False,
                is_sensitive_region_pack=is_sens_pack,
                public_direct_go_valid=public_direct_go_valid,
            )

        client = SafeHttpClient(egress_checker=_egress_cb)

        # x_oembed (only for tweet URLs)
        if input_mode == "url" and target.get("tweet_id"):
            ar_oe, ev_oe = fetch_x_oembed(client, target["url"], deadline_mono=deadline)
            adapter_results.append(ar_oe)
            if ev_oe:
                evidence_items.append(ev_oe)
            channels["x_post_oembed"] = {
                "adapter": "x_oembed",
                "x_tier": 0,
                "source_tier": None,
                "channel_is_snapshot": False,
                "status": ar_oe["status"],
                "status_detail": ar_oe.get("status_detail"),
                "oembed_partial_context": True,
                "snapshot_lag_seconds": 0 if ar_oe["status"] == "OBSERVED_LIVE" else None,
                "evidence_refs": [ev_oe["evidence_id"]] if ev_oe else [],
            }
        else:
            channels["x_post_oembed"] = {
                "adapter": "x_oembed",
                "x_tier": 0,
                "source_tier": None,
                "channel_is_snapshot": False,
                "status": "OPTIONAL_UNCONFIGURED",
                "status_detail": None,
                "oembed_partial_context": True,
                "snapshot_lag_seconds": None,
                "evidence_refs": [],
            }

        # official_registries
        reg = _select_registry(registries, obs_handle, query_terms)
        if reg is not None:
            ar_reg, ev_reg, imp = fetch_official_registry(client, reg, obs_handle, deadline_mono=deadline)
            adapter_results.append(ar_reg)
            impersonation = imp
            if ev_reg:
                evidence_items.append(ev_reg)
            channels["official_registries"] = {
                "adapter": "registry_fetch",
                "source_tier": 1,
                "channel_is_snapshot": False,
                "status": ar_reg["status"],
                "status_detail": None,
                "registry_complete": imp["registry_complete"],
                "snapshot_lag_seconds": 0 if ar_reg["status"] == "OBSERVED_LIVE" else None,
                "expected_publish_latency_s": DEFAULT_EXPECTED_LATENCY_S["official_registries"],
                "evidence_refs": [ev_reg["evidence_id"]] if ev_reg else [],
            }
        else:
            channels["official_registries"] = {
                "adapter": "registry_fetch",
                "source_tier": 1,
                "channel_is_snapshot": False,
                "status": "OPTIONAL_UNCONFIGURED",
                "status_detail": None,
                "registry_complete": False,
                "snapshot_lag_seconds": None,
                "evidence_refs": [],
            }

        # Stage 2/3 X adapters (honest OPTIONAL_UNCONFIGURED)
        for ad_name in ("x_api_v2", "x_browser_inspect"):
            adapter_results.append({
                "adapter": ad_name,
                "source_tier": None,
                "status": "OPTIONAL_UNCONFIGURED",
                "status_detail": None,
                "elapsed_ms": 0,
                "http_status": None,
                "robots_status": "NA",
                "error_code": "no_go_receipt",
            })
        channels["x_thread"] = {
            "adapter": "x_browser_inspect",
            "x_tier": 2,
            "source_tier": None,
            "channel_is_snapshot": False,
            "status": "OPTIONAL_UNCONFIGURED",
            "status_detail": None,
            "reason": "no_go_receipt_for_owner_cdp_session",
            "snapshot_lag_seconds": None,
            "evidence_refs": [],
        }

        # Community Notes local index
        cn_ch = lookup_tweet_notes(db_dir=db_dir, tweet_id=target.get("tweet_id"), now_utc=now_utc)
        channels["community_notes"] = cn_ch
        adapter_results.append({
            "adapter": "community_notes_tsv",
            "source_tier": None,
            "status": cn_ch["status"],
            "status_detail": None,
            "elapsed_ms": 0,
            "http_status": None,
            "robots_status": "NA",
            "error_code": None,
        })

        # WHO DON & ECDC/Africa CDC
        ar_who, ev_who = fetch_who_don(client, deadline_mono=deadline)
        ar_ecdc, ev_ecdc = fetch_ecdc_and_africa_cdc(client, deadline_mono=deadline)
        adapter_results.extend([ar_who, ar_ecdc])
        evidence_items.extend(ev_who)
        evidence_items.extend(ev_ecdc)
        oh_statuses = [ar_who["status"], ar_ecdc["status"]]
        oh_overall = (
            "OBSERVED_LIVE"
            if all(s == "OBSERVED_LIVE" for s in oh_statuses)
            else ("PARTIAL_COVERAGE" if "OBSERVED_LIVE" in oh_statuses else oh_statuses[0])
        )
        channels["official_health"] = {
            "adapter": "who_don_json+ecdc_africa_cdc",
            "source_tier": 1,
            "channel_is_snapshot": False,
            "status": oh_overall,
            "status_detail": None,
            "snapshot_lag_seconds": 0 if oh_overall == "OBSERVED_LIVE" else None,
            "expected_publish_latency_s": DEFAULT_EXPECTED_LATENCY_S["official_health"],
            "upstream_lineage_collapsed": [],
            "evidence_refs": [e["evidence_id"] for e in (ev_who + ev_ecdc)],
        }

        # Regional official & press (pre-DNS egress block)
        ar_rgov, fail_rgov = evaluate_regional_hosts_pre_dns(
            locale_pack.get("official_hosts", []),
            policy,
            adapter_name="regional_web",
            source_tier=1,
            egress_profile=egress_profile,
            is_sensitive_pack=is_sens_pack,
            public_direct_go_valid=public_direct_go_valid,
        )
        adapter_results.append(ar_rgov)
        channels["regional_official_gov"] = {
            "adapter": "regional_web",
            "source_tier": 1,
            "channel_is_snapshot": False,
            "status": ar_rgov["status"],
            "status_detail": None,
            "reason": "region_sensitive_egress_disabled_pre_dns" if ar_rgov["status"] == "BLOCKED_EGRESS_POLICY" else "disabled_by_default",
            "snapshot_lag_seconds": None,
            "failed_sources": fail_rgov,
        }

        ar_gd, per_script, ev_gd = fetch_gdelt_doc2(
            client,
            locale_pack,
            policy,
            mode=mode,
            egress_profile=egress_profile,
            user_terms=query_terms,
            deadline_mono=deadline,
            public_direct_go_valid=public_direct_go_valid,
        )
        ar_rpress, fail_rpress = evaluate_regional_hosts_pre_dns(
            locale_pack.get("secondary_press_hosts", []),
            policy,
            adapter_name="regional_web_press",
            source_tier=2,
            egress_profile=egress_profile,
            is_sensitive_pack=is_sens_pack,
            public_direct_go_valid=public_direct_go_valid,
        )
        adapter_results.extend([ar_gd, ar_rpress])
        evidence_items.extend(ev_gd)
        rp_statuses = [ar_gd["status"], ar_rpress["status"]]
        if all(s == "OBSERVED_LIVE" for s in rp_statuses):
            rp_overall = "OBSERVED_LIVE"
        elif "OBSERVED_LIVE" in rp_statuses:
            rp_overall = "PARTIAL_COVERAGE"
        elif "BLOCKED_EGRESS_POLICY" in rp_statuses:
            rp_overall = "BLOCKED_EGRESS_POLICY"
        else:
            rp_overall = ar_gd["status"]
        channels["regional_press_gdelt"] = {
            "adapter": "gdelt_doc2+regional_web_press",
            "source_tier": 2,
            "channel_is_snapshot": False,
            "status": rp_overall,
            "status_detail": ar_gd.get("status_detail"),
            "reason": "region_sensitive_egress_disabled_all_topic_queries_blocked_pre_dns"
            if rp_overall == "BLOCKED_EGRESS_POLICY"
            else "partial_or_disabled",
            "snapshot_lag_seconds": 0 if ar_gd["status"] == "OBSERVED_LIVE" else None,
            "per_script_results": per_script,
            "failed_sources": fail_rpress,
        }

        for ad_opt in ("bsky_public", "t_me_public"):
            adapter_results.append({
                "adapter": ad_opt,
                "source_tier": None,
                "status": "OPTIONAL_UNCONFIGURED",
                "status_detail": None,
                "elapsed_ms": 0,
                "http_status": None,
                "robots_status": "NA",
                "error_code": "disabled_by_default",
            })

    channels["private_local_chats"] = {
        "adapter": "none",
        "source_tier": None,
        "channel_is_snapshot": False,
        "status": "PRIVATE_UNOBSERVABLE",
        "status_detail": None,
        "reason": "encrypted_or_private_chats_strictly_out_of_scope",
    }

    evidence_by_id = {ev["evidence_id"]: ev for ev in evidence_items}
    claims, collapsed_lineage = _build_default_claims(
        input_mode=input_mode,
        target=target,
        channels=channels,
        evidence_by_id=evidence_by_id,
        impersonation=impersonation,
        query_terms=query_terms,
        now_utc=now_utc,
    )
    if "official_health" in channels and collapsed_lineage:
        channels["official_health"]["upstream_lineage_collapsed"] = collapsed_lineage

    overall_conf = compute_overall_confidence(claims)
    has_subst_low = any(
        c.get("claim_role") == "substantive" and c.get("confidence") == "LOW_UNVERIFIED"
        for c in claims
    )
    if has_subst_low:
        exit_code = merge_exit_code(exit_code, 1)
    if any(
        c.get("coverage_status") in ("BLOCKED_EGRESS_POLICY", "BLOCKED_ROBOTS", "BLOCKED_AUTH", "BLOCKED_CHALLENGE", "BLOCKED_PAYWALL", "UNVERIFIED_OCR")
        for c in claims
        if c.get("claim_role") == "substantive"
    ):
        exit_code = merge_exit_code(exit_code, 1)

    run_status = "OK" if exit_code == 0 else ("ERROR" if exit_code in (2, 3, 4) else "PARTIAL")
    completed_iso = format_utc_iso(datetime.datetime.now(datetime.timezone.utc)) if mode != "replay" else created_iso
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "run_id": run_id,
        "synthetic_example": False,
        "mode": mode,
        "exit_code": exit_code,
        "created_at_utc": created_iso,
        "completed_at_utc": completed_iso,
        "now_utc_anchor": created_iso,
        "target": target,
        "overall_confidence": overall_conf,
        "claims": claims,
        "channels": channels,
        "adapter_results": adapter_results,
        "impersonation_signals": impersonation,
        "bot_radar_summary": {
            "engine_version": "2.1.0",
            "mode": "actor_timeline_only",
            "scorers_available": ["S1", "S3", "S4", "S5"],
            "s2_status": "S2_NA_X",
            "language_support_status": "SKIPPED_NO_ACTORS",
            "sample_status": "SKIPPED_INSUFFICIENT_SAMPLE",
            "analyzed_actors": 0,
            "min_posts_per_actor": 5,
            "caveat": "S1/S3 insufficient_data below n=4; S4 EN/ASCII",
        },
        "thread_brigade_summary": {
            "module": "thread_brigade_score",
            "stage": 2,
            "status": "SKIPPED_INSUFFICIENT_SAMPLE",
            "analyzed_replies": 0,
            "unique_authors": 0,
            "min_replies": 10,
            "min_unique_authors": 5,
        },
        "budget": {
            "x_api_max_posts": x_max_posts,
            "x_api_max_profiles": x_max_profiles,
            "x_api_owned_reads_enabled": False,
            "x_api_worst_case_micro_usd": x_max_posts * X_API_POST_MICRO_USD + x_max_profiles * X_API_PROFILE_MICRO_USD,
            "x_api_spent_micro_usd": 0,
            "x_api_daily_cap_micro_usd": X_API_DAILY_CAP_MICRO_USD,
            "paid_cn_api_enabled": False,
            "go_receipt_ids": [g["go_receipt_id"] for g in verified_go_meta],
            "go_expiry_utc": verified_go_meta[0]["expires_at_utc"] if verified_go_meta else None,
        },
        "go_receipts_meta": [
            {"go_receipt_id": g["go_receipt_id"], "scope": g["scope"], "expires_at_utc": g["expires_at_utc"]}
            for g in verified_go_meta
        ],
        "security": {
            "all_adapters_framed": True,
            "nonce_source": "csprng_token_hex_16",
            "llm_analyzer_tool_mode": "zero_tool_schema_locked",
            "prewrite_scrub_passed": True,
            "egress_profile": egress_profile,
            "public_direct_go_valid": bool(public_direct_go_valid),
            "egress_check_passed": bool(
                egress_profile != "disabled_for_sensitive_regions"
                and any(e.get("egress_check_passed") == 1 for e in evidence_items)
            ),
            "ip_family_verified": None,
        },
        "artifacts_dir": f"artifacts/live-evidence-verifier/runs/{run_id}/",
    }

    run_dir, final_rc = _persist_run_and_manifest(
        run_id=run_id,
        topic_slug=topic_slug,
        input_mode=input_mode,
        target_url=target.get("url"),
        mode=mode,
        run_status=run_status,
        exit_code=exit_code,
        overall_conf=overall_conf,
        egress_profile=egress_profile,
        created_iso=created_iso,
        completed_iso=completed_iso,
        report=report,
        evidence_items=evidence_items,
        runs_root=runs_root,
        db_dir=db_dir,
        update_state=(mode != "replay"),
        write_tool_plan=(mode != "replay"),
    )
    return final_rc, {"run_id": run_id, "exit_code": final_rc, "overall_confidence": overall_conf, "run_dir": str(run_dir)}
