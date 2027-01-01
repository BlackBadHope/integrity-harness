"""Fail-closed standalone verifier for RSI certificates (hash, HMAC attestation, TTL, live disk parity, ledger chain)."""
from __future__ import annotations

import hmac
import json
import math
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .crypto_bind import (
    CERT_ATTESTATION_ALG,
    CERT_ATTESTATION_DOMAIN,
    CERT_ATTESTATION_LEGACY_DOMAIN,
    sha256_canonical,
    MAX_CERT_TTL_S,
    MAX_CLOCK_SKEW_S,
    cert_canonical_body,
    compute_cert_digest,
    compute_cert_hmac,
    compute_tree_hashes,
    load_verification_keyring,
    parse_utc_iso,
)
from .ledger import ledger_lock, read_ledger_entries, verify_ledger_chain

_ALLOWED_VERDICTS = frozenset({"SATURATED_PASS", "CONTINUE_RSI_WAVE", "VALID_HALT", "TEXT_GREEN_GATE"})


def verify_certificate_dict(
    cert: Any,
    *,
    check_disk: bool = False,
    check_ledger: bool = False,
    ledger_path: Path | None = None,
    max_age_s: int | None = None,
    allow_legacy_unsigned: bool = False,
    ignore_expiry: bool = False,
    signing_key_path: Path | None = None,
    now_utc: datetime | None = None,
    op2_pin_opts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify an rsi_certificate.json dict fail-closed across schema, digest, TTL, HMAC, disk, and ledger."""
    errors: list[dict[str, str]] = []
    checks: dict[str, str] = {}

    def _fail(code: str, detail: str) -> None:
        errors.append({"code": code, "detail": detail})

    if not isinstance(cert, dict):
        return {"ok": False, "errors": [{"code": "ERR_SCHEMA", "detail": "certificate_not_dict"}], "error_codes": ["ERR_SCHEMA"], "checks": {}}

    schema = cert.get("schema")
    verdict = str(cert.get("verdict") or "").upper()
    if schema != "rsi.certificate.v1":
        _fail("ERR_SCHEMA", f"unexpected_schema:{schema}")
    if verdict not in _ALLOWED_VERDICTS:
        _fail("ERR_SCHEMA", f"invalid_verdict:{verdict}")

    # Bidirectional fail-closed consistency check for SATURATED_PASS & allow_10_of_10_claim
    raw_allow_10 = cert.get("allow_10_of_10_claim")
    if not isinstance(raw_allow_10, bool):
        _fail("ERR_SCHEMA", f"allow_10_of_10_claim_not_bool:{raw_allow_10!r}")
    allow_10 = raw_allow_10 is True
    if allow_10 and verdict != "SATURATED_PASS":
        _fail("ERR_SCHEMA", f"allow_10_of_10_claim_true_for_verdict:{verdict}")
    if verdict == "TEXT_GREEN_GATE" and allow_10:
        _fail("ERR_SCHEMA", "text_green_gate_forbids_allow_10_of_10_claim")
    cert_gate_tier = str(cert.get("gate_tier") or "").strip().upper()
    if cert_gate_tier == "TEXT_GREEN_GATE" and (verdict == "SATURATED_PASS" or allow_10):
        _fail("ERR_SCHEMA", f"text_green_gate_tier_contradicts_verdict:{verdict}")
    if "is_plan_audit" in cert and not isinstance(cert.get("is_plan_audit"), bool):
        _fail("ERR_SCHEMA", f"is_plan_audit_not_bool:{cert.get('is_plan_audit')!r}")
    if cert.get("is_plan_audit") is True and (verdict == "SATURATED_PASS" or allow_10):
        if cert_gate_tier != "FEASIBILITY_GREEN_GATE":
            _fail("ERR_SCHEMA", f"plan_audit_requires_feasibility_green_gate_tier:{cert_gate_tier or 'MISSING'}")
        fstat = cert.get("feasibility_status")
        if not isinstance(fstat, dict) or fstat.get("valid") is not True:
            _fail("ERR_SCHEMA", "plan_audit_saturated_pass_requires_valid_feasibility_status")
        else:
            f_tier = str(fstat.get("gate_tier") or "").strip().upper()
            f_ver_cnt = fstat.get("verified_count")
            f_sweep_cnt = fstat.get("consumer_sweep_count")
            if f_tier != "FEASIBILITY_GREEN_GATE":
                _fail("ERR_SCHEMA", f"plan_audit_feasibility_status_tier_invalid:{f_tier or 'MISSING'}")
            if type(f_ver_cnt) is not int or f_ver_cnt <= 0:
                _fail("ERR_SCHEMA", f"plan_audit_feasibility_verified_count_invalid:{f_ver_cnt!r}")
            if type(f_sweep_cnt) is not int or f_sweep_cnt <= 0:
                _fail("ERR_SCHEMA", f"plan_audit_consumer_sweep_count_invalid:{f_sweep_cnt!r}")
    if verdict == "SATURATED_PASS" and not allow_10:
        _fail("ERR_SCHEMA", "saturated_pass_requires_allow_10_of_10_claim_true")
    if allow_10 or verdict == "SATURATED_PASS":
        if cert.get("post_edit_drift") is not False:
            _fail("ERR_SCHEMA", f"saturated_pass_requires_post_edit_drift_false:{cert.get('post_edit_drift')!r}")
        p0 = cert.get("open_p0")
        p1 = cert.get("open_p1")
        p2 = cert.get("open_p2")
        if (
            (not isinstance(p0, int) or isinstance(p0, bool) or p0 != 0)
            or (not isinstance(p1, int) or isinstance(p1, bool) or p1 != 0)
            or (not isinstance(p2, int) or isinstance(p2, bool) or p2 != 0)
        ):
            _fail("ERR_SCHEMA", f"saturated_pass_with_defects:p0={p0},p1={p1},p2={p2}")

        def _valid_cov_ratio(val: Any) -> bool:
            return (
                isinstance(val, (int, float))
                and not isinstance(val, bool)
                and math.isfinite(float(val))
                and float(val) >= 0.95
            )

        cert_ver = str(cert.get("cert_format_version") or "1.0").strip()
        _att_raw = cert.get("attestation")
        is_legacy_v1_unsigned_ok = bool(allow_legacy_unsigned) and cert_ver == "1.0" and (_att_raw is None)
        has_eq = "evidence_quality" in cert
        eq = cert.get("evidence_quality")
        is_legacy_v1_no_eq = (
            is_legacy_v1_unsigned_ok
            and (not has_eq)
            and (not cert.get("evidence_sha256"))
        )
        if not is_legacy_v1_no_eq:
            if not isinstance(eq, dict):
                _fail("ERR_SCHEMA", "saturated_pass_missing_or_invalid_evidence_quality")
            else:
                if eq.get("uncompensated_truncation") is not False:
                    _fail(
                        "ERR_SCHEMA",
                        f"saturated_pass_invalid_or_true_uncompensated_truncation:{eq.get('uncompensated_truncation')!r}",
                    )
                raw_sharded = eq.get("sharded_fleet_mode", False)
                if not isinstance(raw_sharded, bool):
                    _fail("ERR_SCHEMA", f"saturated_pass_invalid_sharded_fleet_mode:{raw_sharded!r}")
                if "diff_truncated" in eq and not isinstance(eq.get("diff_truncated"), bool):
                    _fail("ERR_SCHEMA", f"saturated_pass_invalid_diff_truncated:{eq.get('diff_truncated')!r}")
                if raw_sharded is True:
                    if not _valid_cov_ratio(eq.get("effective_diff_coverage_ratio")):
                        _fail(
                            "ERR_SCHEMA",
                            f"saturated_pass_sharded_coverage_invalid:{eq.get('effective_diff_coverage_ratio')!r}",
                        )
                else:
                    if eq.get("diff_truncated") is not False:
                        _fail(
                            "ERR_SCHEMA",
                            f"saturated_pass_with_truncated_diff:{eq.get('diff_truncated')!r}",
                        )
                    if "effective_diff_coverage_ratio" in eq:
                        if not _valid_cov_ratio(eq.get("effective_diff_coverage_ratio")):
                            _fail(
                                "ERR_SCHEMA",
                                f"saturated_pass_below_coverage_floor:{eq.get('effective_diff_coverage_ratio')!r}",
                            )
                    elif "diff_coverage_ratio" in eq:
                        if not _valid_cov_ratio(eq.get("diff_coverage_ratio")):
                            _fail(
                                "ERR_SCHEMA",
                                f"saturated_pass_below_coverage_floor:{eq.get('diff_coverage_ratio')!r}",
                            )
                    else:
                        _fail("ERR_SCHEMA", "saturated_pass_missing_coverage_ratio")

        # 0b. Core-Delivery DoD verification on v2.1+ SATURATED_PASS certs (and any cert carrying dod_pin/require_dod_spec)
        raw_req_dod = cert.get("require_dod_spec")
        has_dod_pin = cert.get("dod_pin") is not None
        eval_mode_str = str(cert.get("eval_mode") or "UNTIL_DOD").strip().upper()
        _tracked = cert.get("tracked_files")
        _sec_core_re = re.compile(
            r"(?:cert_verify|v5_security_ratchet|crypto_bind|rsi_gate|dod_evaluator|strategy_shift|rsi_protocol|rsi_engine|rsi_ctl|sharding_v2|verdict_parser|blind_verify|convergence_gate|reality_probes|ledger|pacer_guard|rsi_bus|ticket_router|win_file_lock|redact|auth|security|hook|wall)",
            re.IGNORECASE,
        )
        _fp_files_ok = (
            isinstance(_tracked, list)
            and 1 <= len(_tracked) <= 3
            and all(isinstance(tf, str) and not _sec_core_re.search(tf.replace("\\", "/")) for tf in _tracked)
        )
        _fp_eq_ok = isinstance(eq, dict) and eq.get("diff_truncated") is False
        is_fast_patch_exempt = (
            eval_mode_str == "FAST_PATCH"
            and raw_req_dod is False
            and cert.get("fast_patch_eligible") is True
            and _fp_files_ok
            and _fp_eq_ok
            and not has_dod_pin
        )
        _v20_cutoff = datetime(2026, 12, 22, 0, 0, 0, tzinfo=timezone.utc)
        _cert_issued_dt = parse_utc_iso(cert.get("issued_utc"))
        _cert_exp_dt = parse_utc_iso(cert.get("expires_utc"))
        _cert_ttl_s = cert.get("ttl_s")
        _v20_ttl_valid = (
            isinstance(_cert_ttl_s, int)
            and not isinstance(_cert_ttl_s, bool)
            and 1 <= _cert_ttl_s <= MAX_CERT_TTL_S
            and _cert_issued_dt is not None
            and _cert_exp_dt is not None
            and _cert_exp_dt == _cert_issued_dt + timedelta(seconds=_cert_ttl_s)
        )
        _is_historical_v20 = (
            cert_ver == "2.0"
            and not has_dod_pin
            and raw_req_dod is None
            and _v20_ttl_valid
            and _cert_issued_dt < _v20_cutoff
            and _cert_exp_dt < _v20_cutoff
        )
        _att_uses_v21_dom = isinstance(_att_raw, dict) and str(_att_raw.get("domain") or "") == CERT_ATTESTATION_DOMAIN
        enforce_dod_here = (
            (cert_ver not in ("1.0", "2.0"))
            or (cert_ver == "1.0" and not is_legacy_v1_unsigned_ok)
            or (cert_ver == "2.0" and not _is_historical_v20)
            or _att_uses_v21_dom
            or (raw_req_dod is True)
            or has_dod_pin
        )
        if enforce_dod_here and not is_fast_patch_exempt:
            dod_pin = cert.get("dod_pin")
            dod_status = cert.get("dod_status")
            dod_proof = cert.get("dod_execution_proof")
            pin_sha = str(dod_pin.get("dod_spec_sha256") or "").strip().lower() if isinstance(dod_pin, dict) else ""
            dod_ok_pin = len(pin_sha) == 64 and all(ch in "0123456789abcdef" for ch in pin_sha)
            ds_sha = str(dod_status.get("dod_spec_sha256") or "").strip().lower() if isinstance(dod_status, dict) else ""
            ds_sha_ok = bool(ds_sha) and hmac.compare_digest(ds_sha, pin_sha)
            em_val = dod_status.get("execution_mismatches") if isinstance(dod_status, dict) else None
            dod_green_ok = (
                isinstance(dod_status, dict)
                and dod_status.get("dod_green") is True
                and isinstance(dod_status.get("u_dod"), int)
                and not isinstance(dod_status.get("u_dod"), bool)
                and dod_status.get("u_dod") == 0
                and isinstance(em_val, list)
                and len(em_val) == 0
            )
            proof_ok = False
            proof_err_detail = "missing_dod_execution_proof"
            if isinstance(dod_proof, dict):
                p_schema_ok = dod_proof.get("schema") == "rsi.dod_execution_proof.v1"
                p_exec = dod_proof.get("executed_count")
                p_pass = dod_proof.get("passed_count")
                p_fail = dod_proof.get("failed_count")
                p_counts_ok = (
                    isinstance(p_exec, int) and not isinstance(p_exec, bool) and p_exec >= 1
                    and isinstance(p_pass, int) and not isinstance(p_pass, bool) and p_pass == p_exec
                    and isinstance(p_fail, int) and not isinstance(p_fail, bool) and p_fail == 0
                )
                p_tree_clean = dod_proof.get("tree_mutated") is False
                p_spec_sha = str(dod_proof.get("dod_spec_sha256") or "").strip().lower()
                p_spec_ok = bool(p_spec_sha) and hmac.compare_digest(p_spec_sha, pin_sha)
                cert_tree_sha = str(cert.get("target_tree_sha256") or "").strip().lower()
                p_tree_sha = str(dod_proof.get("target_tree_sha256") or "").strip().lower()
                p_tree_bind_ok = (
                    len(cert_tree_sha) == 64
                    and all(ch in "0123456789abcdef" for ch in cert_tree_sha)
                    and len(p_tree_sha) == 64
                    and all(ch in "0123456789abcdef" for ch in p_tree_sha)
                    and hmac.compare_digest(p_tree_sha, cert_tree_sha)
                )
                raw_psha = str(dod_proof.get("proof_sha256") or "").strip().lower()
                ds_psha = str(dod_status.get("execution_proof_sha256") or "").strip().lower() if isinstance(dod_status, dict) else ""
                p_canon_ok = False
                if len(raw_psha) == 64 and all(ch in "0123456789abcdef" for ch in raw_psha):
                    try:
                        p_body = {k: v for k, v in dod_proof.items() if k != "proof_sha256"}
                        p_canon_ok = hmac.compare_digest(raw_psha, sha256_canonical(p_body))
                    except Exception:
                        p_canon_ok = False
                p_checks_raw = dod_proof.get("checks")
                p_check_ids = (
                    [str(ch.get("id") or "").strip() for ch in p_checks_raw if isinstance(ch, dict)]
                    if isinstance(p_checks_raw, list)
                    else []
                )
                p_checks_ok = (
                    isinstance(p_checks_raw, list)
                    and p_counts_ok
                    and len(p_checks_raw) == p_exec
                    and len(p_check_ids) == len(p_checks_raw)
                    and all(bool(cid) for cid in p_check_ids)
                    and len(set(p_check_ids)) == len(p_check_ids)
                    and all(
                        isinstance(ch, dict)
                        and ch.get("passed") is True
                        and ch.get("tree_mutated") is False
                        for ch in p_checks_raw
                    )
                )
                p_ds_match = bool(ds_psha) and hmac.compare_digest(ds_psha, raw_psha)
                if p_schema_ok and p_counts_ok and p_checks_ok and p_tree_clean and p_spec_ok and p_tree_bind_ok and p_canon_ok and p_ds_match:
                    proof_ok = True
                else:
                    proof_err_detail = (
                        f"dod_execution_proof_invalid:schema={p_schema_ok},counts={p_counts_ok},checks={p_checks_ok},"
                        f"clean={p_tree_clean},spec={p_spec_ok},tree={p_tree_bind_ok},canon={p_canon_ok},ds={p_ds_match}"
                    )
            if not dod_ok_pin:
                _fail("ERR_DOD_PIN_MISSING", "saturated_pass_requires_valid_dod_pin_sha256")
                checks["dod"] = "FAIL"
            elif not ds_sha_ok:
                _fail("ERR_DOD_PIN_MISMATCH", f"dod_status_sha={ds_sha[:16]}!=dod_pin_sha={pin_sha[:16]}")
                checks["dod"] = "FAIL"
            elif not dod_green_ok:
                _fail("ERR_DOD_NOT_GREEN", f"saturated_pass_requires_dod_green_u_dod_0:dod_status={dod_status!r}")
                checks["dod"] = "FAIL"
            elif not proof_ok:
                _fail("ERR_DOD_EXECUTION_PROOF_INVALID", proof_err_detail)
                checks["dod"] = "FAIL"
            else:
                checks["dod"] = "PASS"
        elif is_fast_patch_exempt:
            checks["dod"] = "FAST_PATCH_EXEMPT"
        elif cert_ver == "2.0":
            checks["dod"] = "LEGACY_V20_EXEMPT"

    # 1. Canonical certificate_sha256 self-integrity
    stored_sha = str(cert.get("certificate_sha256") or "").strip().lower()
    if not stored_sha:
        _fail("ERR_HASH_MISMATCH", "missing_certificate_sha256")
        checks["digest"] = "FAIL"
    else:
        try:
            calc_sha = compute_cert_digest(cert)
        except Exception as exc:
            calc_sha = ""
            _fail("ERR_HASH_MISMATCH", f"canonical_hash_error:{type(exc).__name__}")
        if calc_sha and hmac.compare_digest(stored_sha, calc_sha):
            checks["digest"] = "PASS"
        elif calc_sha:
            _fail("ERR_HASH_MISMATCH", f"stored={stored_sha[:16]}!=calc={calc_sha[:16]}")
            checks["digest"] = "FAIL"

    # 2. Freshness / TTL / clock skew
    now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    issued_dt = parse_utc_iso(cert.get("issued_utc"))
    _ver_for_ttl = str(cert.get("cert_format_version") or "1.0").strip()
    has_v2_ttl = (
        ("ttl_s" in cert)
        or ("expires_utc" in cert)
        or (_ver_for_ttl in ("2.0", "2.1"))
        or (cert.get("attestation") is not None)
    )
    if issued_dt is None:
        _fail("ERR_SCHEMA", f"invalid_issued_utc:{cert.get('issued_utc')}")
        checks["freshness"] = "FAIL"
    else:
        if issued_dt > now_dt + timedelta(seconds=MAX_CLOCK_SKEW_S):
            _fail("ERR_CLOCK_SKEW", f"issued_utc_in_future:{cert.get('issued_utc')}")
        age_s = (now_dt - issued_dt).total_seconds()
        if max_age_s is not None:
            if isinstance(max_age_s, bool) or not isinstance(max_age_s, int) or max_age_s < 0:
                _fail("ERR_MAX_AGE", f"invalid_max_age_s:{max_age_s}")
            elif age_s > float(max_age_s):
                _fail("ERR_MAX_AGE", f"age_s={round(age_s, 1)}>{max_age_s}")
        if has_v2_ttl:
            ttl_s = cert.get("ttl_s")
            exp_dt = parse_utc_iso(cert.get("expires_utc"))
            if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or ttl_s < 1 or ttl_s > MAX_CERT_TTL_S:
                _fail("ERR_TTL_OUT_OF_BOUNDS", f"ttl_s={ttl_s}(allowed 1..{MAX_CERT_TTL_S})")
            elif exp_dt is None:
                _fail("ERR_TTL_MISMATCH", f"invalid_expires_utc:{cert.get('expires_utc')}")
            else:
                expected_exp = issued_dt + timedelta(seconds=ttl_s)
                if exp_dt != expected_exp:
                    _fail("ERR_TTL_MISMATCH", f"expires_utc={cert.get('expires_utc')}!=issued+ttl")
                elif not ignore_expiry and now_dt > exp_dt:
                    _fail("ERR_EXPIRED", f"expired_at:{cert.get('expires_utc')}")
        checks["freshness"] = "FAIL" if any(e["code"] in ("ERR_CLOCK_SKEW", "ERR_MAX_AGE", "ERR_TTL_OUT_OF_BOUNDS", "ERR_TTL_MISMATCH", "ERR_EXPIRED") for e in errors) else "PASS"

    # 3. HMAC-SHA256 Attestation
    att = cert.get("attestation")
    ver_for_sig = str(cert.get("cert_format_version") or "1.0").strip()
    if att is None:
        if allow_legacy_unsigned and ver_for_sig == "1.0":
            checks["signature"] = "LEGACY_UNSIGNED_ALLOWED"
        else:
            _fail("ERR_UNSIGNED", "missing_attestation_block")
            checks["signature"] = "FAIL"
    elif not isinstance(att, dict):
        _fail("ERR_SIG_INVALID", "attestation_not_dict")
        checks["signature"] = "FAIL"
    elif ver_for_sig not in ("2.0", "2.1"):
        _fail("ERR_DOMAIN_MISMATCH", f"attested_cert_requires_v2_format_version:{ver_for_sig}")
        checks["signature"] = "FAIL"
    else:
        alg = str(att.get("alg") or "")
        dom = str(att.get("domain") or "")
        kid = str(att.get("key_id") or "").strip().lower()
        sig = str(att.get("signature_hex") or "").strip().lower()
        expected_dom = CERT_ATTESTATION_LEGACY_DOMAIN if ver_for_sig == "2.0" else CERT_ATTESTATION_DOMAIN
        if alg != CERT_ATTESTATION_ALG:
            _fail("ERR_ALG_UNSUPPORTED", f"alg={alg}")
            checks["signature"] = "FAIL"
        elif dom != expected_dom:
            _fail("ERR_DOMAIN_MISMATCH", f"domain={dom}!=expected={expected_dom}")
            checks["signature"] = "FAIL"
        elif not kid or not sig:
            _fail("ERR_SIG_INVALID", "missing_key_id_or_signature_hex")
            checks["signature"] = "FAIL"
        else:
            keys, revoked_ids = load_verification_keyring(signing_key_path)
            if not keys:
                _fail("ERR_KEY_MISSING", "no_local_signing_key_available")
                checks["signature"] = "FAIL"
            elif kid in revoked_ids:
                _fail("ERR_KEY_REVOKED", f"revoked_key_id:{kid}")
                checks["signature"] = "FAIL"
            elif kid not in keys:
                _fail("ERR_KEY_ID_MISMATCH", f"unknown_key_id:{kid}")
                checks["signature"] = "FAIL"
            else:
                body = cert_canonical_body(cert)
                expected_sha = compute_cert_digest(cert)
                expected_sig = compute_cert_hmac(keys[kid], kid, body, expected_sha, domain=dom)
                if hmac.compare_digest(sig, expected_sig):
                    checks["signature"] = "PASS"
                else:
                    _fail("ERR_SIG_INVALID", "hmac_signature_mismatch")
                    checks["signature"] = "FAIL"

    # 3b. Additive Operator 2.0 POSIX sandbox policy & Ed25519 pin guard (legacy certs untouched)
    from .op2_pin_guard import POSIX_POLICY_KEYS, verify_op2_policy_and_pins

    _has_op2_policy_surface = (
        op2_pin_opts is not None
        or "cold_start_runtime" in cert
        or "require_posix_cold_start_sandbox" in cert
        or cert.get("target_os") == "posix"
        or any(k in cert for k in (POSIX_POLICY_KEYS - {"manifest_sha256"}))
    )
    if _has_op2_policy_surface:
        _op2_res = verify_op2_policy_and_pins(cert, **(op2_pin_opts or {}))
        if not _op2_res["ok"]:
            for _oe in _op2_res["errors"]:
                _fail(f"ERR_OP2_{_oe['code'].upper()}", _oe.get("detail") or _oe["code"])
            checks["op2_policy"] = "FAIL"
        else:
            checks["op2_policy"] = f"PASS:{_op2_res['policy_state']}"

    # 4. Optional live disk parity check
    if check_disk:
        raw_root = cert.get("target_root")
        tracked = cert.get("tracked_files")
        exp_tree = str(cert.get("target_tree_sha256") or "").strip().lower()
        if not isinstance(raw_root, str) or not raw_root.strip() or not isinstance(tracked, list) or not tracked or not exp_tree:
            _fail("ERR_MISSING_DISK_METADATA", "certificate_missing_target_root_or_tracked_files_for_disk_check")
            checks["disk"] = "FAIL"
        else:
            troot = Path(raw_root).resolve()
            if not troot.exists() or not troot.is_dir():
                _fail("ERR_DISK_DRIFT", f"target_root_missing:{troot}")
                checks["disk"] = "FAIL"
            else:
                paths: list[Path] = []
                escaped = False
                for rel in tracked:
                    if not isinstance(rel, str) or not rel.strip():
                        _fail("ERR_PATH_ESCAPE", "invalid_tracked_file_entry")
                        escaped = True
                        break
                    cand = (troot / rel).resolve()
                    try:
                        cand.relative_to(troot)
                    except ValueError:
                        _fail("ERR_PATH_ESCAPE", f"tracked_file_escapes_root:{rel}")
                        escaped = True
                        break
                    paths.append(cand)
                if escaped:
                    checks["disk"] = "FAIL"
                else:
                    cur_tree, _, _ = compute_tree_hashes(troot, paths)
                    if hmac.compare_digest(cur_tree.lower(), exp_tree):
                        checks["disk"] = "PASS"
                    else:
                        _fail("ERR_DISK_DRIFT", f"live_tree={cur_tree[:16]}!=cert_tree={exp_tree[:16]}")
                        checks["disk"] = "FAIL"

    # 5. Optional ledger inclusion & hash-chain verification
    if check_ledger:
        if ledger_path is None:
            _fail("ERR_LEDGER_MISSING", "ledger_path_not_supplied")
            checks["ledger"] = "FAIL"
        else:
            lp = Path(ledger_path)
            if not lp.exists():
                _fail("ERR_LEDGER_MISSING", f"ledger_not_found:{lp}")
                checks["ledger"] = "FAIL"
            else:
                with ledger_lock(lp):
                    chain_ok, chain_errs = verify_ledger_chain(lp)
                    if not chain_ok:
                        _fail("ERR_LEDGER_CORRUPT", chain_errs[0] if chain_errs else "chain_invalid")
                        checks["ledger"] = "FAIL"
                    else:
                        want_entry_sha = str(cert.get("ledger_entry_sha256") or "").strip().lower()
                        if not want_entry_sha:
                            _fail("ERR_LEDGER_ENTRY_MISSING", "certificate_missing_ledger_entry_sha256")
                            checks["ledger"] = "FAIL"
                        else:
                            entries = read_ledger_entries(lp)
                            matched = next(
                                (e for e in entries if str(e.get("entry_sha256") or "").strip().lower() == want_entry_sha),
                                None,
                            )
                            if matched is None:
                                _fail("ERR_LEDGER_ENTRY_MISSING", f"entry_not_in_ledger:{want_entry_sha[:16]}")
                                checks["ledger"] = "FAIL"
                            else:
                                mismatches: list[str] = []
                                if str(matched.get("run_id") or "") != str(cert.get("run_id") or ""):
                                    mismatches.append("run_id")
                                if matched.get("wave_n") != cert.get("wave_n"):
                                    mismatches.append("wave_n")
                                if str(matched.get("decision") or "").upper() != verdict:
                                    mismatches.append("verdict")
                                if str(matched.get("target_tree_sha256") or "").lower() != str(cert.get("target_tree_sha256") or "").lower():
                                    mismatches.append("target_tree_sha256")
                                if str(matched.get("worker_outputs_sha256") or "").lower() != str(cert.get("worker_outputs_sha256") or "").lower():
                                    mismatches.append("worker_outputs_sha256")
                                def _eq_exact_int(_a: Any, _b: Any) -> bool:
                                    return (
                                        isinstance(_a, int) and not isinstance(_a, bool)
                                        and isinstance(_b, int) and not isinstance(_b, bool)
                                        and _a == _b
                                    )
                                if not (
                                    _eq_exact_int(matched.get("p0"), cert.get("open_p0"))
                                    and _eq_exact_int(matched.get("p1"), cert.get("open_p1"))
                                    and _eq_exact_int(matched.get("p2"), cert.get("open_p2"))
                                ):
                                    mismatches.append("defect_counts")
                                if mismatches:
                                    _fail("ERR_LEDGER_MISMATCH", f"fields_differ:{','.join(mismatches)}")
                                    checks["ledger"] = "FAIL"
                                else:
                                    checks["ledger"] = "PASS"

    return {
        "ok": len(errors) == 0,
        "verdict": verdict,
        "cert_format_version": str(cert.get("cert_format_version") or "1.0"),
        "allow_10_of_10_claim": allow_10,
        "run_id": cert.get("run_id"),
        "wave_n": cert.get("wave_n"),
        "certificate_sha256": stored_sha or None,
        "checks": checks,
        "errors": errors,
        "error_codes": sorted({e["code"] for e in errors}),
    }


def verify_certificate_file(
    cert_path: Path,
    *,
    op2_pin_opts: dict[str, Any] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    cp = Path(cert_path)
    if not cp.is_file():
        return {
            "ok": False,
            "certificate_path": str(cp),
            "errors": [{"code": "ERR_FILE_MISSING", "detail": f"not_found:{cp}"}],
            "error_codes": ["ERR_FILE_MISSING"],
            "checks": {},
        }
    try:
        data = json.loads(cp.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return {
            "ok": False,
            "certificate_path": str(cp),
            "errors": [{"code": "ERR_JSON_CORRUPT", "detail": f"{type(exc).__name__}:{exc}"}],
            "error_codes": ["ERR_JSON_CORRUPT"],
            "checks": {},
        }
    res = verify_certificate_dict(data, op2_pin_opts=op2_pin_opts, **kwargs)
    res["certificate_path"] = str(cp)
    return res
