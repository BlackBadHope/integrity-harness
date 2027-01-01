"""Orthogonal Multi-Plane Verification & Consensus Engine.

Never trust a single sensor, log line, or agent claim before critical transitions:
  1. Require >= min_independent_domains ORTHOGONAL domains (duplicate domains are rejected).
  2. Reject unreadable (`ok=false`) or stale (`age_s > max_age_s`) observations.
  3. Evaluate physical/conservation impossibility rules FIRST ->
     `OBSERVATION_COMPROMISED_ISOLATE` (rc=3) when mutually impossible claims appear together.
  4. Detect cross-domain divergence -> `DIVERGENT_MANUAL_CHECK` (rc=2).
  5. Emit `CONSENSUS_OK` (rc=0) with a deterministic SHA-256 `evidence_sha256` digest.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Any

PROTOCOL = "orthogonal-consensus/v1"

VERDICT_OK = "CONSENSUS_OK"
VERDICT_INSUFFICIENT = "INSUFFICIENT_INDEPENDENT_DOMAINS"
VERDICT_DIVERGENT = "DIVERGENT_MANUAL_CHECK"
VERDICT_COMPROMISED = "OBSERVATION_COMPROMISED_ISOLATE"

RC_MAP: dict[str, int] = {
    VERDICT_OK: 0,
    VERDICT_INSUFFICIENT: 2,
    VERDICT_DIVERGENT: 2,
    VERDICT_COMPROMISED: 3,
}

DEFAULT_PROFILES: dict[str, dict[str, Any]] = {
    "deploy-rollout": {
        "description": "Verify production rollout across 3 orthogonal planes (no single-plane trust).",
        "min_independent_domains": 3,
        "domains": [
            "control_plane:orchestrator_status",
            "data_plane:live_http_error_rate",
            "artifact_plane:running_image_digest",
        ],
        "impossibility_rule": (
            "Rollout cannot report HEALTHY traffic while container process is CRASHLOOP "
            "and running digest does not match target release."
        ),
    },
    "database-failover": {
        "description": "Verify primary/replica cutover across engine state, replication lag, and external probe.",
        "min_independent_domains": 3,
        "domains": [
            "engine_plane:read_write_role",
            "replication_plane:wal_lsn_progress",
            "client_plane:synthetic_write_readback",
        ],
        "impossibility_rule": (
            "Node cannot claim PRIMARY_WRITABLE simultaneously while synthetic write returns READ_ONLY."
        ),
    },
    "ci-release-gate": {
        "description": "Verify release readiness across static lint, clean-room test suite, and artifact hash.",
        "min_independent_domains": 3,
        "domains": [
            "static_plane:linter_and_types",
            "execution_plane:clean_room_tests",
            "packaging_plane:artifact_sha256_and_leak_scan",
        ],
        "impossibility_rule": (
            "Release cannot claim READY when artifact leak scan reports FAIL or test execution is FAIL."
        ),
    },
    "service-health": {
        "description": "Verify live service state across host supervisor, socket listener, and external probe.",
        "min_independent_domains": 2,
        "domains": [
            "host_plane:process_supervisor",
            "network_plane:external_synthetic_probe",
        ],
        "impossibility_rule": (
            "Service cannot be STOPPED in host supervisor while serving live 200 OK on external probe."
        ),
    },
}


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _condition_matches(cond: dict[str, Any], obs: dict[str, Any] | None) -> bool:
    if obs is None:
        return False
    expected_claim = str(cond.get("claim") or "").strip().upper()
    if expected_claim and obs["claim"] != expected_claim:
        return False
    metric_key = cond.get("metric")
    if isinstance(metric_key, str) and metric_key:
        metrics = obs.get("metrics") or {}
        val = metrics.get(metric_key)
        if not isinstance(val, (int, float)):
            return False
        min_val = cond.get("min_value")
        max_val = cond.get("max_value")
        if isinstance(min_val, (int, float)) and float(val) < float(min_val):
            return False
        if isinstance(max_val, (int, float)) and float(val) > float(max_val):
            return False
    return True


def evaluate_observations(
    observations: list[dict[str, Any]],
    *,
    min_independent_domains: int = 3,
    impossibility_checks: list[dict[str, Any]] | None = None,
    subject: str = "unspecified",
    evaluated_utc: str | None = None,
) -> dict[str, Any]:
    """Evaluate observations from orthogonal domains and return a SHA-256 bound verdict."""
    if min_independent_domains < 1:
        raise ValueError("min_independent_domains must be >= 1")

    seen_domains: dict[str, dict[str, Any]] = {}
    duplicate_domains: list[str] = []
    stale_or_failed: list[str] = []

    for obs in observations or []:
        if not isinstance(obs, dict):
            continue
        dom = str(obs.get("domain") or "").strip().lower()
        if not dom:
            continue
        if dom in seen_domains:
            duplicate_domains.append(dom)
            continue
        ok = bool(obs.get("ok", True))
        age_s = obs.get("age_s")
        max_age_s = obs.get("max_age_s")
        is_stale = (
            isinstance(age_s, (int, float))
            and isinstance(max_age_s, (int, float))
            and float(age_s) > float(max_age_s)
        )
        if not ok or is_stale:
            stale_or_failed.append(f"{dom}:{'stale' if is_stale else 'unreadable'}")
            continue
        seen_domains[dom] = {
            "domain": dom,
            "source": str(obs.get("source") or dom),
            "claim": str(obs.get("claim") or "").strip().upper(),
            "age_s": age_s,
            "metrics": obs.get("metrics") if isinstance(obs.get("metrics"), dict) else {},
        }

    # 1. Physical / conservation impossibility check FIRST (highest severity).
    impossible_hits: list[dict[str, str]] = []
    for rule in impossibility_checks or []:
        if not isinstance(rule, dict):
            continue
        conds = rule.get("impossible_when_all") or []
        if not conds:
            continue
        if all(
            isinstance(c, dict)
            and _condition_matches(c, seen_domains.get(str(c.get("domain") or "").strip().lower()))
            for c in conds
        ):
            impossible_hits.append(
                {
                    "id": str(rule.get("id") or "unnamed"),
                    "description": str(rule.get("description") or ""),
                }
            )

    distinct_claims = sorted({o["claim"] for o in seen_domains.values() if o["claim"]})
    independent_count = len(seen_domains)

    if impossible_hits:
        verdict = VERDICT_COMPROMISED
        action = "LOCK_CONTOUR_AND_AUDIT_OBSERVATION_ENVIRONMENT"
    elif independent_count < min_independent_domains:
        verdict = VERDICT_INSUFFICIENT
        action = "BLOCK_AUTO_ACTION_NEED_MORE_ORTHOGONAL_SOURCES"
    elif len(distinct_claims) != 1:
        verdict = VERDICT_DIVERGENT
        action = "BLOCK_AUTO_ACTION_AND_DISPATCH_MANUAL_VERIFICATION"
    else:
        verdict = VERDICT_OK
        action = "ALLOW_GUARDED_CONTINUATION"

    report: dict[str, Any] = {
        "protocol": PROTOCOL,
        "evaluated_utc": evaluated_utc or utc_now(),
        "subject": subject,
        "verdict": verdict,
        "rc": RC_MAP[verdict],
        "recommended_action": action,
        "min_independent_domains": min_independent_domains,
        "independent_domains_valid": independent_count,
        "consensus_claim": distinct_claims[0] if verdict == VERDICT_OK else None,
        "distinct_claims": distinct_claims,
        "duplicate_domains_rejected": sorted(set(duplicate_domains)),
        "stale_or_failed_domains": stale_or_failed,
        "impossible_physics_hits": impossible_hits,
        "observations": list(seen_domains.values()),
    }
    report["evidence_sha256"] = hashlib.sha256(
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return report
