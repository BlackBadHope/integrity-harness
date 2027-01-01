"""Review pack builder, wave recorder, local HMAC-SHA256 self-attestation, and proposal exporter.

Note on trust model: `certify_campaign` signs with a local HMAC key stored outside the repo tree.
It provides a local workflow/CI self-attestation and post-run file-drift check — not a third-party
cryptographic proof against an attacker who controls the local signing key.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analyzer import analyze_campaign
from .ledger import (
    VALID_PROVENANCES,
    append_chained_row,
    index_verified_runs,
    ledger_file_lock,
    read_jsonl_rows,
    verify_hash_chain,
)
from .schema import baseline_vector, load_campaign, vector_id
from .security import (
    DEFAULT_CERT_TTL_S,
    MAX_CERT_TTL_S,
    MAX_CLOCK_SKEW_S,
    XYZ_CERT_ALG,
    XYZ_CERT_DOMAIN,
    XYZ_CERT_SCHEMA,
    HardWallError,
    assert_no_reparse_in_chain,
    assert_no_secrets_in_obj,
    atomic_write_json,
    cert_canonical_body,
    compute_cert_hmac,
    compute_tree_hashes,
    extract_local_cli_files,
    load_verification_keys,
    parse_utc_iso,
    redact_secrets,
    sanitize_subprocess_env,
    sha256_canonical,
    sha256_text,
    sign_certificate_dict,
    utc_now_iso,
    validate_cli_argv,
)

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_16_RE = re.compile(r"^[0-9a-fA-F]{16}$")
ALLOWED_LIVE_EXECUTION_PLANES: frozenset[str] = frozenset({
    "blind_reviewer",
    "independent_ci",
    "human_audit",
    "external_llm_reviewer",
})
VALID_P2_POLICIES: frozenset[str] = frozenset({"blocking", "advisory"})
ADVISORY_CERT_VERDICT = "CERTIFIED_P0P1_ZERO_ADVISORY_P2"


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant disallowed in certificate: {token!r}")


def _norm_id(val: Any) -> str:
    return str(val or "").strip().casefold()


def _canonical_reviewer_id(val: Any) -> str:
    """Canonicalize reviewer identity across case and separator aliases (e.g. Reviewer_A == reviewer-a)."""
    return re.sub(r"[\s_\-.]+", "", str(val or "").strip().casefold())


def _campaign_tracked_files(campaign_dir: Path, campaign: dict[str, Any]) -> list[Path]:
    assert_no_reparse_in_chain(campaign_dir, label="campaign_dir")
    raw_cdir = Path(os.path.abspath(str(campaign_dir)))
    assert_no_reparse_in_chain(raw_cdir, label="campaign_dir")
    res_cdir = raw_cdir.resolve()
    files: list[Path] = []
    for base_name in ("campaign.json", "optimal_interaction_matrix.json", "FINAL_OPTIMAL_INTERACTION_REPORT.md"):
        bp = res_cdir / base_name
        assert_no_reparse_in_chain(bp, label=f"tracked_base:{base_name}")
        files.append(bp)
    probe = campaign.get("probe") or {}
    if probe.get("adapter") == "python_callable":
        sp_in = Path(str(probe.get("script") or "probe.py"))
        unnorm_sp = sp_in if sp_in.is_absolute() else (raw_cdir / sp_in)
        assert_no_reparse_in_chain(unnorm_sp, label="tracked_probe_script")
        raw_sp = Path(os.path.abspath(str(unnorm_sp)))
        assert_no_reparse_in_chain(raw_sp, label="tracked_probe_script")
        sp = raw_sp.resolve()
        try:
            sp.relative_to(res_cdir)
        except ValueError as exc:
            raise HardWallError("WALL_3_SCOPE_ESCAPE", f"probe.script escapes campaign_dir: {sp}") from exc
        files.append(sp)
    if probe.get("adapter") == "cli_command":
        raw_argv = [str(t) for t in (probe.get("argv") or [])]
        placeholder_vals: dict[str, list[str]] = {
            "python": [sys.executable],
            "campaign_dir": [str(res_cdir)],
            "category": [str(c.get("id") or "") for c in (campaign.get("categories") or []) if isinstance(c, dict) and c.get("id")],
            "replicate": ["1"],
        }
        for fac in campaign.get("factors") or []:
            if not isinstance(fac, dict) or not fac.get("id"):
                continue
            fid = str(fac["id"])
            lvls = fac.get("levels") or {}
            placeholder_vals[fid] = [str(k) for k in lvls.keys()]
            vals_list = [
                str(spec["val"])
                for spec in lvls.values()
                if isinstance(spec, dict) and "val" in spec
            ]
            if vals_list:
                placeholder_vals[f"{fid}_val"] = list(dict.fromkeys(vals_list))
        expanded_tokens: list[str] = []
        for tok in raw_argv:
            keys = re.findall(r"\{([A-Za-z0-9_]+)\}", tok)
            if not keys:
                expanded_tokens.append(tok)
                continue
            variants = [tok]
            for k in dict.fromkeys(keys):
                vals = placeholder_vals.get(k)
                if not vals:
                    continue
                next_v: list[str] = []
                for base_s in variants:
                    for v in vals:
                        next_v.append(base_s.replace("{" + k + "}", v))
                        if len(next_v) >= 256:
                            break
                    if len(next_v) >= 256:
                        break
                variants = next_v
            for v in variants:
                if "{" in v or "}" in v:
                    raise HardWallError("WALL_3_UNTRACKED_CLI_TEMPLATE", f"Unresolved placeholder in cli_command argv cannot be integrity-tracked: {v!r}")
                expanded_tokens.append(v)
        files.extend(extract_local_cli_files(expanded_tokens, raw_cdir))
    for extra_tf in (campaign.get("tracked_files") or []):
        if not isinstance(extra_tf, str) or not extra_tf.strip():
            raise HardWallError("WALL_3_INVALID_TRACKED_FILE", f"Invalid tracked_files entry: {extra_tf!r}")
        tf_in = Path(extra_tf.strip())
        unnorm_tf = tf_in if tf_in.is_absolute() else (raw_cdir / tf_in)
        assert_no_reparse_in_chain(unnorm_tf, label="tracked_explicit_file")
        raw_tf = Path(os.path.abspath(str(unnorm_tf)))
        assert_no_reparse_in_chain(raw_tf, label="tracked_explicit_file")
        tf_res = raw_tf.resolve()
        try:
            tf_res.relative_to(res_cdir)
        except ValueError as exc:
            raise HardWallError("WALL_3_SCOPE_ESCAPE", f"tracked_files entry escapes campaign_dir: {tf_res}") from exc
        files.append(tf_res)
    return list(dict.fromkeys(files))


def build_review_pack(
    campaign_dir: Path,
    *,
    wave_num: int,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Emit a self-contained, secret-scrubbed `xyz.review_pack.v1` blind audit pack bound to live disk + ledger hashes."""
    campaign, _spec_path, spec_sha = load_campaign(campaign_dir)
    ledger_path = campaign_dir / "ledger.jsonl"
    ledger_ver = verify_hash_chain(ledger_path, require_non_empty=True)
    if not ledger_ver["ok"]:
        raise HardWallError("WALL_3_LEDGER_INVALID", f"Cannot build review pack on invalid/empty ledger: {ledger_ver['errors']}")

    tracked = _campaign_tracked_files(campaign_dir, campaign)
    tree_sha, file_manifest, _ = compute_tree_hashes(campaign_dir, tracked)
    rows = read_jsonl_rows(ledger_path)
    analysis = analyze_campaign(campaign, rows)
    exec_plane = "local_sandbox_live"
    rtb_drift_events = 0
    state_p = campaign_dir / "campaign_state.json"
    if state_p.exists() and not state_p.is_symlink():
        try:
            st_obj = json.loads(state_p.read_text(encoding="utf-8"), parse_constant=_reject_non_finite)
            if isinstance(st_obj, dict):
                if st_obj.get("execution_plane"):
                    exec_plane = str(st_obj["execution_plane"])
                if isinstance(st_obj.get("drift_events"), int):
                    rtb_drift_events = int(st_obj["drift_events"])
        except Exception:
            pass

    b0_st = analysis.get("baseline_b0")
    b0_compact = (
        {
            "vec_id": b0_st.get("vec_id"),
            "n_rows": b0_st.get("n_rows"),
            "stages": b0_st.get("stages"),
            "medians": b0_st.get("medians"),
            "iqrs": b0_st.get("iqrs"),
            "hard_fail": b0_st.get("hard_fail"),
            "hard_fail_reasons": b0_st.get("hard_fail_reasons") or [],
        }
        if isinstance(b0_st, dict)
        else None
    )
    err_by_vec = analysis.get("error_rows_by_vec_id") or {}
    err_compact = dict(list(err_by_vec.items())[:8])

    full_pareto = analysis.get("pareto_frontier") or []
    pareto_snap: list[dict[str, Any]] = list(full_pareto[:25])
    seen_p_ids = {str(p.get("vec_id")) for p in pareto_snap if isinstance(p, dict)}
    for must_v in (analysis.get("global_optimal_vector"), analysis.get("zero_deploy_fallback")):
        if isinstance(must_v, dict) and str(must_v.get("vec_id")) not in seen_p_ids:
            for p in full_pareto:
                if isinstance(p, dict) and str(p.get("vec_id")) == str(must_v.get("vec_id")):
                    pareto_snap.append(p)
                    seen_p_ids.add(str(p.get("vec_id")))
                    break

    factor_glossary = {
        str(f.get("id")): {
            "name": str(f.get("name") or ""),
            "baseline": str(f.get("baseline", "0")),
            "levels": f.get("levels") or {},
        }
        for f in (campaign.get("factors") or [])
        if isinstance(f, dict) and f.get("id")
    }

    matrix_snippet, _ = redact_secrets(json.dumps({
        "campaign_id": campaign["campaign_id"],
        "campaign_dir_name": campaign_dir.name,
        "target_system": campaign["target_system"],
        "description": str(campaign.get("description") or f"Live factorial study of {campaign['target_system']}")[:300],
        "execution_plane": exec_plane,
        "rtb_drift_events": rtb_drift_events,
        "ledger_rows": ledger_ver["rows"],
        "ledger_chain_verified": bool(ledger_ver["ok"]),
        "ledger_verified_links": int(ledger_ver["rows"]),
        "ledger_tail_sha256": ledger_ver["tail_sha256"],
        "provenance_counts": analysis["provenance_counts"],
        "error_rows_by_vec_id": err_compact,
        "factor_glossary": factor_glossary,
        "baseline_b0": b0_compact,
        "baseline_b0_by_category": analysis.get("baseline_b0_by_category") or {},
        "ofat_active_rule": analysis.get("ofat_active_rule") or "max_scalar_snr >= 2.0 or any_ofat_cliff",
        "noise_floors": analysis.get("noise_floors") or {},
        "pareto_frontier_total": len(full_pareto),
        "pareto_frontier_truncated": len(pareto_snap) < len(full_pareto),
        "pareto_frontier": pareto_snap,
        "global_optimal_vector": analysis["global_optimal_vector"],
        "zero_deploy_fallback": analysis["zero_deploy_fallback"],
        "ofat_ranking": [
            {"factor": r["factor"], "max_scalar_snr": r["max_scalar_snr"], "active": r["active"], "active_reason": r.get("active_reason", "unknown")}
            for r in analysis["ofat_ranking"][:10]
        ],
        "top_interactions": analysis["interactions"][:10],
        "cliffs": analysis["cliffs"][:10],
        "per_category_matrix": analysis["per_category_matrix"],
    }, ensure_ascii=False, separators=(",", ":")))

    nonce = secrets.token_hex(12)
    wave_id = f"XYZ_AUDIT_W{int(wave_num)}_{nonce[:8]}"

    lenses = [
        (
            f"AUDIT_W{wave_num}_EXP_MATH",
            "EXPERIMENTAL_STATISTICS",
            "Independent Experimental & Mathematical Audit: verify baseline B0 presence, OFAT/factorial return-to-baseline integrity, "
            "no fallback placeholder metrics on error, exact 2-way interaction I(Xi,Xj) signs, Pareto dominance vs hard_fail vetoes, "
            "and statistical honesty of the global/per-category recommendations.",
        ),
        (
            f"AUDIT_W{wave_num}_SEC_BOUNDARY",
            "SECURITY_TRUST_BOUNDARY",
            "Independent Security & Provenance Audit: verify 4 Hard Walls compliance, zero secret/PII leakage, "
            "hash-chain ledger integrity, zero unauthorized mutations outside campaign sandbox, and honest execution-plane disclosure.",
        ),
    ]

    review_tasks: list[dict[str, Any]] = []
    for tid, lens_name, focus in lenses:
        prompt_text = (
            f"You are an independent BLIND reviewer ({lens_name}) for XYZ Matrix campaign `{campaign['campaign_id']}`.\n"
            f"Wave ID: `{wave_id}` | Nonce: `{nonce}` | Campaign Tree SHA-256: `{tree_sha}` | Ledger Tail SHA-256: `{ledger_ver['tail_sha256']}`.\n"
            f"Audit Scope: {focus}\n\n"
            f"=== VERIFIED CAMPAIGN SNAPSHOT (SECRET-SCRUBBED) ===\n{matrix_snippet}\n\n"
            f"=== TRACKED FILE HASHES ===\n{json.dumps(file_manifest, ensure_ascii=False)}\n\n"
            "Return STRICT JSON inside a ```json``` block with exact keys:\n"
            '{"schema":"xyz.review_verdict.v1","wave_id":"' + wave_id + '","nonce":"' + nonce + '",'
            '"reviewer_id":"' + tid + '","lens":"' + lens_name + '",'
            '"campaign_tree_sha256":"' + tree_sha + '","ledger_tail_sha256":"' + ledger_ver["tail_sha256"] + '",'
            '"verdict":"PASS|FAIL","open_p0":0,"open_p1":0,"open_p2":0,'
            '"findings":[{"severity":"P0|P1|P2","title":"...","evidence":"...","fix":"..."}],'
            '"probes_checked":["..."]}\n'
            "Be skeptical and evidence-driven. Never rubber-stamp PASS if any concrete defect exists."
        )
        review_tasks.append({
            "id": tid,
            "title": f"Blind Review Wave {wave_num} — {lens_name}",
            "lens": lens_name,
            "prompt": prompt_text,
        })

    pack = {
        "schema": "xyz.review_pack.v1",
        "created_utc": utc_now_iso(),
        "wave_id": wave_id,
        "wave_num": int(wave_num),
        "nonce": nonce,
        "campaign_id": campaign["campaign_id"],
        "spec_sha256": spec_sha,
        "campaign_tree_sha256": tree_sha,
        "ledger_tail_sha256": ledger_ver["tail_sha256"],
        "ledger_rows": ledger_ver["rows"],
        "tracked_files": file_manifest,
        "tasks": review_tasks,
    }
    assert_no_secrets_in_obj(pack, context="review_pack")
    target_out = out_path or (campaign_dir / "verification" / f"review_pack_wave{int(wave_num)}.json")
    atomic_write_json(target_out, pack, allowed_root=campaign_dir)
    issued_log = campaign_dir / "verification" / "issued_packs.jsonl"
    append_chained_row(
        issued_log,
        {
            "campaign_id": campaign["campaign_id"],
            "wave_id": wave_id,
            "nonce": nonce,
            "campaign_tree_sha256": tree_sha,
            "ledger_tail_sha256": ledger_ver["tail_sha256"],
            "reviewer_ids": [t["id"] for t in review_tasks],
            "provenance": "LIVE_DIRECT",
        },
        allowed_root=campaign_dir,
    )
    return {
        "ok": True,
        "wave_id": wave_id,
        "nonce": nonce,
        "out_path": str(target_out),
        "campaign_tree_sha256": tree_sha,
        "ledger_tail_sha256": ledger_ver["tail_sha256"],
        "task_count": len(review_tasks),
    }


def record_wave(
    campaign_dir: Path,
    *,
    wave_id: str,
    reviewer_id: str,
    open_p0: int,
    open_p1: int,
    open_p2: int,
    nonce: str = "",
    execution_plane: str = "blind_reviewer",
    reply_sha256: str = "",
    findings: list[dict[str, Any]] | None = None,
    require_issued_pack: bool = True,
    p2_policy: str = "blocking",
) -> dict[str, Any]:
    """Append a blind review wave verdict to hash-chained waves.jsonl with automatic clean_streak=0 reset."""
    p2_pol = str(p2_policy or "blocking").strip().lower()
    if p2_pol not in VALID_P2_POLICIES:
        raise ValueError(f"p2_policy must be one of {sorted(VALID_P2_POLICIES)}, got {p2_policy!r}")
    campaign, _spec_path, spec_sha = load_campaign(campaign_dir)
    ledger_ver = verify_hash_chain(campaign_dir / "ledger.jsonl", require_non_empty=True)
    if not ledger_ver["ok"]:
        raise HardWallError("WALL_3_LEDGER_INVALID", f"Invalid ledger before record-wave: {ledger_ver['errors']}")
    tracked = _campaign_tracked_files(campaign_dir, campaign)
    tree_sha, _, _ = compute_tree_hashes(campaign_dir, tracked)

    for name, val in (("open_p0", open_p0), ("open_p1", open_p1), ("open_p2", open_p2)):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"{name} must be a non-negative integer (not bool), got {val!r}")
    p0, p1, p2 = open_p0, open_p1, open_p2
    findings_list = list(findings or [])
    f_counts = {"P0": 0, "P1": 0, "P2": 0}
    for item in findings_list:
        if isinstance(item, dict):
            sev = str(item.get("severity") or "").strip().upper()
            if sev in f_counts:
                f_counts[sev] += 1
    if (p0 == 0 and p1 == 0 and p2 == 0) and findings_list:
        raise ValueError("Cannot record CLEAN_PASS (0/0/0) with non-empty findings list")
    if f_counts["P0"] > p0 or f_counts["P1"] > p1 or f_counts["P2"] > p2:
        raise ValueError(f"findings severity counts {f_counts} exceed declared open_p0/p1/p2=({p0},{p1},{p2})")
    wid_s = str(wave_id).strip()
    rid_s = str(reviewer_id).strip()
    rsha = str(reply_sha256 or "").strip().lower()
    eff_nonce = str(nonce or "").strip()
    plane_s = str(execution_plane or "").strip()
    if not wid_s or not rid_s:
        raise ValueError("wave_id and reviewer_id are required")
    if not eff_nonce:
        raise ValueError("nonce is required (explicit wave/pack nonce, no silent random fallback)")
    if plane_s not in ALLOWED_LIVE_EXECUTION_PLANES:
        raise ValueError(f"execution_plane must be one of {sorted(ALLOWED_LIVE_EXECUTION_PLANES)}, got {plane_s!r}")
    if not _HEX_64_RE.match(rsha):
        raise ValueError("reply_sha256 must be an explicit 64-char hex SHA-256 of the verified blind reviewer reply")

    issued_log = campaign_dir / "verification" / "issued_packs.jsonl"
    assert_no_reparse_in_chain(issued_log, label="issued_packs_log")
    if issued_log.exists():
        iv = verify_hash_chain(issued_log, require_non_empty=False)
        if not iv["ok"]:
            raise HardWallError("WALL_3_ISSUED_PACKS_CORRUPT", f"Corrupt issued_packs.jsonl: {iv['errors'][:3]}")
        issued_rows = read_jsonl_rows(issued_log)
    else:
        issued_rows = []
    matched_issued = [ir for ir in issued_rows if _norm_id(ir.get("wave_id")) == _norm_id(wid_s)]
    if matched_issued:
        ir = matched_issued[-1]
        if (
            _norm_id(ir.get("nonce")) != _norm_id(eff_nonce)
            or ir.get("campaign_tree_sha256") != tree_sha
            or ir.get("ledger_tail_sha256") != ledger_ver["tail_sha256"]
        ):
            raise ValueError(f"Wave {wid_s} nonce/tree/ledger does not match issued review pack binding")
    elif require_issued_pack:
        raise ValueError(f"Wave {wid_s} not found in verification/issued_packs.jsonl (require_issued_pack=True)")

    waves_path = campaign_dir / "waves.jsonl"
    is_strict_clean = (p0 == 0 and p1 == 0 and p2 == 0)
    is_advisory_clean = (p2_pol == "advisory" and p0 == 0 and p1 == 0)
    is_clean = is_strict_clean or is_advisory_clean
    verdict_s = "CLEAN_PASS" if is_strict_clean else ("CLEAN_PASS_ADVISORY_P2" if is_advisory_clean else "OPEN_FINDINGS")

    with ledger_file_lock(waves_path):
        prev_waves = read_jsonl_rows(waves_path)
        same_state_waves: list[dict[str, Any]] = [
            pw for pw in prev_waves
            if pw.get("campaign_tree_sha256") == tree_sha and pw.get("ledger_tail_sha256") == ledger_ver["tail_sha256"]
        ]
        tail_clean_waves: list[dict[str, Any]] = []
        for pw in reversed(prev_waves):
            pw_matches_policy = (
                (pw.get("verdict") == "CLEAN_PASS" and pw.get("open_p0") == 0 and pw.get("open_p1") == 0 and pw.get("open_p2") == 0)
                if p2_pol == "blocking"
                else (pw.get("verdict") in ("CLEAN_PASS", "CLEAN_PASS_ADVISORY_P2") and pw.get("open_p0") == 0 and pw.get("open_p1") == 0)
            )
            if (
                pw.get("campaign_tree_sha256") == tree_sha
                and pw.get("ledger_tail_sha256") == ledger_ver["tail_sha256"]
                and pw_matches_policy
            ):
                tail_clean_waves.append(pw)
            else:
                break
        prev_streak = len(tail_clean_waves)

        wid_cf = _norm_id(wid_s)
        rid_cf = _canonical_reviewer_id(rid_s)
        nonce_cf = _norm_id(eff_nonce)
        if not rid_cf:
            raise ValueError("reviewer_id must contain alphanumeric characters")
        if any(_norm_id(pw.get("wave_id")) == wid_cf for pw in same_state_waves):
            raise ValueError(f"Duplicate wave_id rejected (anti-rubber-stamp): {wid_s}")
        if any(_norm_id(pw.get("nonce")) == nonce_cf for pw in same_state_waves):
            raise ValueError(f"Reused nonce rejected (anti-rubber-stamp): {eff_nonce}")
        if any(str(pw.get("reply_sha256") or "").lower() == rsha for pw in same_state_waves):
            raise ValueError(f"Reused reply_sha256 rejected (anti-rubber-stamp): {rsha[:16]}")
        if is_clean and any(_canonical_reviewer_id(pw.get("reviewer_id")) == rid_cf for pw in tail_clean_waves):
            raise ValueError(f"Duplicate reviewer_id in trailing clean streak rejected (anti-rubber-stamp): {rid_s}")

        clean_streak_after = (prev_streak + 1) if is_clean else 0
        row = append_chained_row(
            waves_path,
            {
                "campaign_id": campaign["campaign_id"],
                "spec_sha256": spec_sha,
                "wave_id": wid_s,
                "reviewer_id": rid_s,
                "nonce": eff_nonce,
                "execution_plane": plane_s,
                "campaign_tree_sha256": tree_sha,
                "ledger_tail_sha256": ledger_ver["tail_sha256"],
                "open_p0": p0,
                "open_p1": p1,
                "open_p2": p2,
                "p2_policy": p2_pol,
                "verdict": verdict_s,
                "clean_streak_after": clean_streak_after,
                "reply_sha256": rsha,
                "findings": list(findings or []),
                "provenance": "LIVE_DIRECT",
            },
            allowed_root=campaign_dir,
            _lock_already_held=True,
        )
    return {
        "ok": is_clean,
        "exit_code": 0 if is_clean else 1,
        "wave": row,
        "clean_streak": clean_streak_after,
    }


def _run_quality_check(campaign_dir: Path, quality_argv: list[str] | None) -> dict[str, Any]:
    """Run an optional pluggable quality gate command (e.g. pytest/ruff) or built-in syntax+secret check."""
    if quality_argv:
        safe_argv = validate_cli_argv(quality_argv)
        try:
            proc = subprocess.run(
                safe_argv,
                capture_output=True,
                text=True,
                cwd=str(campaign_dir),
                env=sanitize_subprocess_env({"PYTHONUTF8": "1"}),
                timeout=60.0,
                creationflags=_NO_WINDOW,
            )
            raw = (proc.stdout or "") + "\n" + (proc.stderr or "")
            return {
                "ok": proc.returncode == 0,
                "status": "PASS" if proc.returncode == 0 else "FAIL",
                "exit_code": proc.returncode,
                "receipt_sha256": sha256_text(raw),
            }
        except Exception as exc:
            return {"ok": False, "status": "ERROR", "error": str(exc), "receipt_sha256": sha256_text(str(exc))}

    # Built-in zero-dependency quality gate: compile-check tracked .py files & verify zero secrets
    checked: list[str] = []
    for py_file in sorted(campaign_dir.glob("*.py")):
        assert_no_reparse_in_chain(py_file, label="quality_py")
        src = py_file.read_text(encoding="utf-8")
        try:
            compile(src, str(py_file), "exec")
        except SyntaxError as exc:
            return {
                "ok": False,
                "status": "SYNTAX_ERROR",
                "error": f"{py_file.name}: {exc}",
                "receipt_sha256": sha256_text(f"SYNTAX:{py_file.name}:{exc}"),
            }
        assert_no_secrets_in_obj(src, context=f"quality_gate:{py_file.name}")
        checked.append(py_file.name)
    return {
        "ok": True,
        "status": "PASS",
        "checked_python_files": checked,
        "receipt_sha256": sha256_canonical({"builtin_quality_gate": "PASS", "files": checked}),
    }


def certify_campaign(
    campaign_dir: Path,
    *,
    min_clean_waves: int = 2,
    key_path: Path | None = None,
    ttl_s: int = DEFAULT_CERT_TTL_S,
    quality_argv: list[str] | None = None,
    allow_advisory_p2: bool = False,
) -> dict[str, Any]:
    """Issue HMAC-SHA256 signed `xyz_certificate.json` iff ledger, live baseline, quality check, and >=2 clean waves hold."""
    campaign, _spec_path, spec_sha = load_campaign(campaign_dir)
    ledger_path = campaign_dir / "ledger.jsonl"
    waves_path = campaign_dir / "waves.jsonl"

    ledger_ver = verify_hash_chain(ledger_path, require_non_empty=True)
    if not ledger_ver["ok"]:
        return {"ok": False, "exit_code": 2, "verdict": "VALID_HALT", "errors": ["ledger_invalid"] + ledger_ver["errors"]}

    waves_ver = verify_hash_chain(waves_path, require_non_empty=True)
    if not waves_ver["ok"]:
        return {"ok": False, "exit_code": 1, "verdict": "OPEN_FINDINGS", "errors": ["waves_missing_or_invalid"] + waves_ver["errors"]}

    rows = read_jsonl_rows(ledger_path)
    verified_live_rows = list(index_verified_runs(ledger_path).values())
    b0_id = vector_id(baseline_vector(campaign))
    b0_live = [
        r for r in verified_live_rows
        if r.get("vec_id") == b0_id
        and r.get("status") == "ok"
        and r.get("provenance") == "LIVE_DIRECT"
        and bool(str(r.get("raw_out_sha256") or "").strip())
    ]
    if not b0_live:
        return {"ok": False, "exit_code": 1, "verdict": "OPEN_FINDINGS", "errors": ["missing_live_direct_baseline_b0"]}

    tracked = _campaign_tracked_files(campaign_dir, campaign)
    tree_sha, manifest, _ = compute_tree_hashes(campaign_dir, tracked)

    waves = read_jsonl_rows(waves_path)
    tail_clean: list[dict[str, Any]] = []
    for w in reversed(waves):
        w_ok = (
            (w.get("verdict") in ("CLEAN_PASS", "CLEAN_PASS_ADVISORY_P2") and w.get("open_p0") == 0 and w.get("open_p1") == 0)
            if allow_advisory_p2
            else (w.get("verdict") == "CLEAN_PASS" and w.get("open_p0") == 0 and w.get("open_p1") == 0 and w.get("open_p2") == 0)
        )
        if (
            w_ok
            and w.get("campaign_tree_sha256") == tree_sha
            and w.get("ledger_tail_sha256") == ledger_ver["tail_sha256"]
        ):
            tail_clean.append(w)
        else:
            break

    req_waves = max(2, int(min_clean_waves))
    tail_req = tail_clean[:req_waves]
    distinct_wave_ids = {_norm_id(w.get("wave_id")) for w in tail_req if _norm_id(w.get("wave_id"))}
    distinct_nonces = {_norm_id(w.get("nonce")) for w in tail_req if _norm_id(w.get("nonce"))}
    distinct_reviewers = {_canonical_reviewer_id(w.get("reviewer_id")) for w in tail_req if _canonical_reviewer_id(w.get("reviewer_id"))}
    distinct_replies = {str(w.get("reply_sha256") or "").lower() for w in tail_req}
    valid_replies = all(_HEX_64_RE.match(str(w.get("reply_sha256") or "")) for w in tail_req)
    valid_planes = all(str(w.get("execution_plane") or "") in ALLOWED_LIVE_EXECUTION_PLANES for w in tail_req)
    if (
        len(tail_clean) < req_waves
        or len(distinct_wave_ids) < req_waves
        or len(distinct_nonces) < req_waves
        or len(distinct_reviewers) < req_waves
        or len(distinct_replies) < req_waves
        or not valid_replies
        or not valid_planes
    ):
        return {
            "ok": False,
            "exit_code": 1,
            "verdict": "OPEN_FINDINGS",
            "errors": [
                f"clean_streak_or_independence_insufficient:streak={len(tail_clean)},waves={len(distinct_wave_ids)},reviewers={len(distinct_reviewers)},nonces={len(distinct_nonces)},replies={len(distinct_replies)},replies_ok={valid_replies},planes_ok={valid_planes}"
            ],
            "clean_streak": len(tail_clean),
        }

    q_receipt = _run_quality_check(campaign_dir, quality_argv)
    if not q_receipt.get("ok"):
        return {"ok": False, "exit_code": 1, "verdict": "OPEN_FINDINGS", "errors": [f"quality_check_failed:{q_receipt}"]}

    advisory_p2_total = sum(int(w.get("open_p2") or 0) for w in tail_req)
    is_advisory_cert = bool(allow_advisory_p2 and advisory_p2_total > 0)
    cert_verdict = ADVISORY_CERT_VERDICT if is_advisory_cert else "CERTIFIED_2_CLEAN_WAVES"
    analysis = analyze_campaign(campaign, rows)
    cert_body = {
        "campaign_id": campaign["campaign_id"],
        "target_system": campaign["target_system"],
        "spec_sha256": spec_sha,
        "verdict": cert_verdict,
        "strict_zero_findings": bool(not is_advisory_cert),
        "p2_policy": "advisory" if is_advisory_cert else "blocking",
        "advisory_p2_total": advisory_p2_total,
        "open_p0": 0,
        "open_p1": 0,
        "open_p2": advisory_p2_total if is_advisory_cert else 0,
        "clean_streak": len(tail_clean),
        "min_clean_waves": req_waves,
        "campaign_tree_sha256": tree_sha,
        "tracked_files": manifest,
        "ledger_rows": ledger_ver["rows"],
        "ledger_chain_verified": bool(ledger_ver["ok"]),
        "ledger_verified_links": int(ledger_ver["rows"]),
        "ledger_tail_sha256": ledger_ver["tail_sha256"],
        "waves_rows": waves_ver["rows"],
        "waves_tail_sha256": waves_ver["tail_sha256"],
        "quality_receipt": q_receipt,
        "provenance_counts": analysis["provenance_counts"],
        "global_optimal_vector": analysis["global_optimal_vector"],
        "clean_waves": [
            {
                "wave_id": w["wave_id"],
                "reviewer_id": w["reviewer_id"],
                "nonce": w["nonce"],
                "execution_plane": w["execution_plane"],
                "reply_sha256": w["reply_sha256"],
                "row_sha256": w["row_sha256"],
            }
            for w in reversed(tail_clean[:req_waves])
        ],
    }
    assert_no_secrets_in_obj(cert_body, context="xyz_certificate_body")
    signed = sign_certificate_dict(cert_body, key_path=key_path, ttl_s=ttl_s)
    assert_no_secrets_in_obj(signed, context="xyz_certificate")
    cert_path = campaign_dir / "xyz_certificate.json"
    atomic_write_json(cert_path, signed, allowed_root=campaign_dir)
    return {
        "ok": True,
        "exit_code": 0,
        "verdict": signed["verdict"],
        "cert_path": str(cert_path),
        "certificate": signed,
    }


def verify_certificate(
    campaign_dir: Path,
    *,
    cert_path: Path | None = None,
    key_path: Path | None = None,
    check_disk: bool = True,
    check_ledger: bool = True,
    ignore_expiry: bool = False,
    allow_advisory_p2: bool = False,
) -> dict[str, Any]:
    """Fail-closed verifier for xyz_certificate.json (reparse guard, schema, digest, HMAC domain, TTL, disk & waves parity)."""
    cp = cert_path or (campaign_dir / "xyz_certificate.json")
    assert_no_reparse_in_chain(cp, label="certificate")
    if not cp.exists():
        return {"ok": False, "exit_code": 2, "errors": [f"missing_cert:{cp}"]}
    try:
        cert = json.loads(cp.read_text(encoding="utf-8"), parse_constant=_reject_non_finite)
    except Exception as exc:
        return {"ok": False, "exit_code": 2, "errors": [f"corrupt_cert_json:{exc}"]}
    if not isinstance(cert, dict):
        return {"ok": False, "exit_code": 2, "errors": ["cert_not_dict"]}
    errors: list[str] = []

    if cert.get("schema") != XYZ_CERT_SCHEMA:
        errors.append(f"invalid_schema:{cert.get('schema')}")
    verdict = cert.get("verdict")
    is_adv_cert = (verdict == ADVISORY_CERT_VERDICT)
    if verdict == "CERTIFIED_2_CLEAN_WAVES":
        if cert.get("strict_zero_findings") is not True:
            errors.append("strict_zero_findings_must_be_true_for_certified")
        if any(isinstance(cert.get(k), bool) or cert.get(k) != 0 for k in ("open_p0", "open_p1", "open_p2")):
            errors.append("nonzero_or_invalid_open_findings")
        if int(cert.get("advisory_p2_total") or 0) != 0:
            errors.append("strict_cert_cannot_carry_advisory_p2")
    elif is_adv_cert and allow_advisory_p2:
        if cert.get("strict_zero_findings") is not False:
            errors.append("advisory_p2_cert_cannot_claim_strict_zero")
        if cert.get("p2_policy") != "advisory":
            errors.append("advisory_p2_cert_missing_p2_policy_advisory")
        if any(isinstance(cert.get(k), bool) or cert.get(k) != 0 for k in ("open_p0", "open_p1")):
            errors.append("nonzero_or_invalid_open_p0_p1")
        adv_tot = cert.get("advisory_p2_total")
        if isinstance(adv_tot, bool) or not isinstance(adv_tot, int) or adv_tot < 1 or cert.get("open_p2") != adv_tot:
            errors.append("invalid_advisory_p2_total")
    else:
        errors.append(f"invalid_verdict:{verdict}")

    raw_min_w = cert.get("min_clean_waves", 2)
    raw_streak = cert.get("clean_streak", 0)
    if isinstance(raw_min_w, bool) or not isinstance(raw_min_w, int) or raw_min_w < 2:
        errors.append(f"invalid_min_clean_waves:{raw_min_w!r}")
        min_w = 2
    else:
        min_w = raw_min_w
    if isinstance(raw_streak, bool) or not isinstance(raw_streak, int) or raw_streak < min_w:
        errors.append("insufficient_clean_streak")

    q_rec = cert.get("quality_receipt") or {}
    if not isinstance(q_rec, dict) or q_rec.get("ok") is not True or q_rec.get("status") != "PASS":
        errors.append(f"quality_receipt_not_pass:{q_rec.get('status') if isinstance(q_rec, dict) else 'INVALID'}")

    prov_counts = cert.get("provenance_counts")
    if (
        not isinstance(prov_counts, dict)
        or not prov_counts
        or any(k not in VALID_PROVENANCES or isinstance(v, bool) or not isinstance(v, int) or v < 0 for k, v in prov_counts.items())
        or int(prov_counts.get("LIVE_DIRECT", 0)) < 1
    ):
        errors.append("invalid_or_missing_live_direct_provenance_counts")

    cw = cert.get("clean_waves") or []
    tail_cw = cw[-min_w:] if isinstance(cw, list) and len(cw) >= min_w else []
    tail_all_dicts = len(tail_cw) == min_w and all(isinstance(x, dict) for x in tail_cw)
    if not tail_all_dicts:
        errors.append("clean_waves_malformed_or_insufficient")
    else:
        cw_replies_ok = all(_HEX_64_RE.match(str(x.get("reply_sha256") or "")) for x in tail_cw)
        cw_planes_ok = all(str(x.get("execution_plane") or "") in ALLOWED_LIVE_EXECUTION_PLANES for x in tail_cw)
        if (
            len({_canonical_reviewer_id(x.get("reviewer_id")) for x in tail_cw if _canonical_reviewer_id(x.get("reviewer_id"))}) < min_w
            or len({_norm_id(x.get("wave_id")) for x in tail_cw if _norm_id(x.get("wave_id"))}) < min_w
            or len({_norm_id(x.get("nonce")) for x in tail_cw if _norm_id(x.get("nonce"))}) < min_w
            or len({str(x.get("reply_sha256") or "").lower() for x in tail_cw}) < min_w
            or not cw_replies_ok
            or not cw_planes_ok
        ):
            errors.append("clean_waves_independence_or_plane_failed")

    body = cert_canonical_body(cert)
    expected_digest = sha256_canonical(body)
    if cert.get("cert_sha256") != expected_digest:
        errors.append("cert_sha256_mismatch")

    att = cert.get("attestation") or {}
    if not isinstance(att, dict) or att.get("alg") != XYZ_CERT_ALG or att.get("domain") != XYZ_CERT_DOMAIN:
        errors.append("invalid_attestation_domain_or_alg")
    else:
        keys = load_verification_keys(key_path)
        sig = str(att.get("hmac_sha256") or "")
        att_kid = str(att.get("key_id") or "").strip().lower()
        if not _HEX_16_RE.match(att_kid):
            errors.append("attestation_key_id_invalid")
        else:
            matched_keys = [(kb, kid) for kb, kid in keys if kid.lower() == att_kid]
            if not matched_keys or not any(hmac.compare_digest(compute_cert_hmac(body, kb, domain=XYZ_CERT_DOMAIN), sig) for kb, _ in matched_keys):
                errors.append("hmac_signature_invalid")

    issued = parse_utc_iso(cert.get("issued_utc"))
    expires = parse_utc_iso(cert.get("expires_utc"))
    if not issued or not expires:
        errors.append("invalid_timestamps")
    else:
        ttl_actual = (expires - issued).total_seconds()
        if ttl_actual <= 0 or ttl_actual > MAX_CERT_TTL_S:
            errors.append(f"ttl_out_of_bounds:{ttl_actual}")
        if not ignore_expiry:
            now = datetime.now(timezone.utc)
            if (issued - now).total_seconds() > MAX_CLOCK_SKEW_S:
                errors.append("issued_in_future")
            if now > expires:
                errors.append("certificate_expired")

    if check_ledger:
        lv = verify_hash_chain(campaign_dir / "ledger.jsonl", require_non_empty=True)
        if not lv["ok"] or lv["tail_sha256"] != cert.get("ledger_tail_sha256"):
            errors.append("ledger_parity_mismatch")
        else:
            try:
                camp_for_b0, _, _ = load_campaign(campaign_dir)
                b0_id_v = vector_id(baseline_vector(camp_for_b0))
                live_b0 = [
                    r for r in index_verified_runs(campaign_dir / "ledger.jsonl").values()
                    if r.get("vec_id") == b0_id_v
                    and r.get("status") == "ok"
                    and r.get("provenance") == "LIVE_DIRECT"
                    and bool(str(r.get("raw_out_sha256") or "").strip())
                ]
                if not live_b0:
                    errors.append("missing_live_direct_baseline_b0_in_ledger")
            except Exception:
                errors.append("baseline_b0_verification_failed")
        wv = verify_hash_chain(campaign_dir / "waves.jsonl", require_non_empty=True)
        if not wv["ok"] or wv["tail_sha256"] != cert.get("waves_tail_sha256"):
            errors.append("waves_parity_mismatch")
        else:
            all_w = read_jsonl_rows(campaign_dir / "waves.jsonl")
            tail_w = all_w[-min_w:] if len(all_w) >= min_w else []
            if len(tail_w) < min_w or len(cw) < min_w:
                errors.append("clean_waves_tail_contiguity_failed")
            else:
                for item, wrow in zip(cw[-min_w:], tail_w):
                    w_verdict_ok = (
                        wrow.get("verdict") in ("CLEAN_PASS", "CLEAN_PASS_ADVISORY_P2")
                        if is_adv_cert
                        else (wrow.get("verdict") == "CLEAN_PASS" and not isinstance(wrow.get("open_p2"), bool) and wrow.get("open_p2") == 0)
                    )
                    if (
                        wrow.get("row_sha256") != item.get("row_sha256")
                        or wrow.get("wave_id") != item.get("wave_id")
                        or wrow.get("reviewer_id") != item.get("reviewer_id")
                        or wrow.get("nonce") != item.get("nonce")
                        or wrow.get("reply_sha256") != item.get("reply_sha256")
                        or wrow.get("execution_plane") != item.get("execution_plane")
                        or str(wrow.get("execution_plane") or "") not in ALLOWED_LIVE_EXECUTION_PLANES
                        or not w_verdict_ok
                        or isinstance(wrow.get("open_p0"), bool) or wrow.get("open_p0") != 0
                        or isinstance(wrow.get("open_p1"), bool) or wrow.get("open_p1") != 0
                        or isinstance(wrow.get("open_p2"), bool) or not isinstance(wrow.get("open_p2"), int) or wrow.get("open_p2") < 0
                        or wrow.get("campaign_tree_sha256") != cert.get("campaign_tree_sha256")
                        or wrow.get("ledger_tail_sha256") != cert.get("ledger_tail_sha256")
                    ):
                        errors.append("clean_waves_tail_parity_failed")
                        break
                if is_adv_cert and sum(int(wrow.get("open_p2") or 0) for wrow in tail_w) != cert.get("advisory_p2_total"):
                    errors.append("advisory_p2_total_tail_mismatch")

    if check_disk:
        campaign, _, cur_spec_sha = load_campaign(campaign_dir)
        if cert.get("campaign_id") != campaign.get("campaign_id"):
            errors.append("campaign_id_mismatch")
        if cert.get("spec_sha256") != cur_spec_sha:
            errors.append("spec_sha256_mismatch")
        tracked = _campaign_tracked_files(campaign_dir, campaign)
        cur_tree_sha, _, _ = compute_tree_hashes(campaign_dir, tracked)
        if cur_tree_sha != cert.get("campaign_tree_sha256"):
            errors.append("post_cert_disk_drift_detected")

    return {"ok": len(errors) == 0, "exit_code": 0 if not errors else 2, "errors": errors, "cert_sha256": expected_digest}


def export_proposal(
    campaign_dir: Path,
    *,
    out_path: Path | None = None,
    key_path: Path | None = None,
    allow_advisory_p2: bool = False,
) -> dict[str, Any]:
    """Export verified Pareto winners, synergies, zero-deploy fallback, and cliffs as read-only JSON (0 live mutations)."""
    campaign, _, spec_sha = load_campaign(campaign_dir)
    ledger_ver = verify_hash_chain(campaign_dir / "ledger.jsonl", require_non_empty=True)
    if not ledger_ver["ok"]:
        raise HardWallError("WALL_3_LEDGER_INVALID", f"Invalid ledger for proposal export: {ledger_ver['errors']}")
    analysis = analyze_campaign(campaign, read_jsonl_rows(campaign_dir / "ledger.jsonl"))
    cert_path = campaign_dir / "xyz_certificate.json"
    assert_no_reparse_in_chain(cert_path, label="export_certificate")
    cert_sha = ""
    certified = False
    if cert_path.exists():
        v = verify_certificate(
            campaign_dir,
            cert_path=cert_path,
            key_path=key_path,
            allow_advisory_p2=allow_advisory_p2,
        )
        certified = bool(v["ok"])
        cert_sha = str(v.get("cert_sha256") or "")

    proposal = {
        "schema": "xyz.candidate_proposal.v1",
        "exported_utc": utc_now_iso(),
        "campaign_id": campaign["campaign_id"],
        "target_system": campaign["target_system"],
        "spec_sha256": spec_sha,
        "ledger_tail_sha256": ledger_ver["tail_sha256"],
        "certified_2_clean_waves": certified,
        "cert_sha256": cert_sha,
        "auto_apply_allowed": False,
        "global_optimal_vector": analysis["global_optimal_vector"],
        "zero_deploy_fallback": analysis["zero_deploy_fallback"],
        "per_category_matrix": analysis["per_category_matrix"],
        "routing_crossover_thresholds": analysis["routing_crossover_thresholds"],
        "top_synergies": [it for it in analysis["interactions"] if it["classification"] == "SUPER_LINEAR_SYNERGY"][:10],
        "operational_cliffs": analysis["cliffs"][:15],
    }
    target = out_path or (campaign_dir / f"xyz_proposal_{campaign['campaign_id']}.json")
    assert_no_secrets_in_obj(proposal, context="xyz_proposal")
    atomic_write_json(target, proposal, allowed_root=campaign_dir)
    return {"ok": True, "exit_code": 0, "out_path": str(target), "certified": certified}
