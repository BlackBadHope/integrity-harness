"""ConfidenceDecisionTable, upstream clustering, and overall confidence (spec v4.3 Appendix B.2)."""

from __future__ import annotations

from typing import Any

from constants import CONFIDENCE_RANK


def compute_cluster_counts(
    links: list[dict[str, str]],
    evidence_by_id: dict[str, dict[str, Any]],
) -> tuple[int, int, int, list[str]]:
    """Collapse upstream_root / canonical_etld1 lineage so reprints count once."""
    support_roots: set[str] = set()
    refute_roots: set[str] = set()
    context_roots: set[str] = set()
    collapsed: list[str] = []
    root_members: dict[str, list[str]] = {}

    for link in links:
        stance = link.get("stance", "")
        if stance == "UNSTABLE_MATCH":
            continue
        ev_id = link.get("evidence_id", "")
        ev = evidence_by_id.get(ev_id)
        if not ev:
            continue
        root = ev.get("upstream_root") or ev.get("cluster_id") or ev.get("canonical_etld1") or ev_id
        root_members.setdefault(root, []).append(ev_id)
        if stance == "SUPPORT":
            support_roots.add(root)
        elif stance == "REFUTE":
            refute_roots.add(root)
        elif stance == "CONTEXT":
            context_roots.add(root)

    for root, members in root_members.items():
        if len(members) > 1:
            collapsed.append(f"{root}: " + " -> ".join(members))
    return len(support_roots), len(refute_roots), len(context_roots), collapsed


def evaluate_claim_confidence(
    *,
    claim_role: str,
    primary_channel_status: str,
    primary_source_tier: int | None,
    primary_is_snapshot: bool,
    claim_coverage_status: str,
    input_mode: str,
    support_clusters: int,
    refute_clusters: int,
    claim_age_seconds: int | None,
    snapshot_lag_seconds: int | None,
    registry_complete: bool = False,
    classification: str | None = None,
    relayed_via_ingest: bool = False,
) -> tuple[str, str, str]:
    """Return (verdict, confidence, confidence_rule) per Appendix B.2 with post-clamp."""
    # Rule 1: conflict_unresolved
    if support_clusters > 0 and refute_clusters > 0:
        verdict, conf, rule = "CONFLICTED", "LOW_UNVERIFIED", "conflict_unresolved"
    # Rule 2: primary_not_live_or_lagged
    elif (
        primary_channel_status != "OBSERVED_LIVE"
        or claim_coverage_status != "OBSERVED_LIVE"
        or input_mode == "screenshot"
        or (
            primary_is_snapshot
            and (
                claim_age_seconds is None
                or snapshot_lag_seconds is None
                or claim_age_seconds < snapshot_lag_seconds
            )
        )
    ):
        verdict, conf, rule = "UNVERIFIED", "LOW_UNVERIFIED", "primary_not_live_or_lagged"
    # Rule 3: authoritative_registry_listed
    elif (
        claim_role == "registry_identity"
        and primary_source_tier == 1
        and primary_channel_status == "OBSERVED_LIVE"
        and registry_complete
        and classification == "OFFICIAL_LISTED"
        and support_clusters >= 1
        and refute_clusters == 0
        and not relayed_via_ingest
    ):
        verdict, conf, rule = "SUPPORTED", "HIGH", "authoritative_registry_listed"
    # Rule 4: authoritative_registry_exception
    elif (
        claim_role == "registry_identity"
        and primary_source_tier == 1
        and primary_channel_status == "OBSERVED_LIVE"
        and registry_complete
        and classification == "UNOFFICIAL_NOT_LISTED"
        and support_clusters >= 1
        and refute_clusters == 0
        and not relayed_via_ingest
    ):
        verdict, conf, rule = "REGISTRY_NOT_LISTED", "HIGH", "authoritative_registry_exception"
    # Rule 5: confirmed_multi_independent_live
    elif (
        claim_role != "registry_identity"
        and primary_source_tier == 1
        and primary_channel_status == "OBSERVED_LIVE"
        and not relayed_via_ingest
        and support_clusters >= 2
        and refute_clusters == 0
        and (snapshot_lag_seconds is None or snapshot_lag_seconds == 0 or (claim_age_seconds is not None and snapshot_lag_seconds <= claim_age_seconds))
    ):
        verdict, conf, rule = "SUPPORTED", "HIGH", "confirmed_multi_independent_live"
    # Rule 6: authoritative_refutation_live
    elif (
        claim_role != "registry_identity"
        and primary_source_tier == 1
        and primary_channel_status == "OBSERVED_LIVE"
        and refute_clusters >= 1
        and support_clusters == 0
        and not relayed_via_ingest
    ):
        conf = "HIGH" if refute_clusters >= 2 else "MEDIUM"
        verdict, rule = "REFUTED", "authoritative_refutation_live"
    # Rule 7: single_live_official_primary_no_conflict
    elif (
        claim_role != "registry_identity"
        and primary_source_tier == 1
        and primary_channel_status == "OBSERVED_LIVE"
        and not relayed_via_ingest
        and support_clusters == 1
        and refute_clusters == 0
    ):
        verdict, conf, rule = "SUPPORTED", "MEDIUM", "single_live_official_primary_no_conflict"
    # Rule 8: ingest_relayed_live_support
    elif (
        primary_source_tier == 1
        and relayed_via_ingest
        and primary_channel_status == "OBSERVED_LIVE"
        and support_clusters >= 1
        and refute_clusters == 0
        and (
            claim_role != "registry_identity"
            or (registry_complete and classification in ("OFFICIAL_LISTED", "UNOFFICIAL_NOT_LISTED"))
        )
    ):
        v = "REGISTRY_NOT_LISTED" if (claim_role == "registry_identity" and classification == "UNOFFICIAL_NOT_LISTED") else "SUPPORTED"
        verdict, conf, rule = v, "MEDIUM", "ingest_relayed_live_support"
    # Rule 9: ingest_relayed_live_refute
    elif (
        claim_role != "registry_identity"
        and primary_source_tier == 1
        and relayed_via_ingest
        and primary_channel_status == "OBSERVED_LIVE"
        and refute_clusters >= 1
        and support_clusters == 0
    ):
        verdict, conf, rule = "REFUTED", "MEDIUM", "ingest_relayed_live_refute"
    # Rule 10: fallback_low
    else:
        verdict, conf, rule = "UNVERIFIED", "LOW_UNVERIFIED", "fallback_low"

    # Mandatory post-clamp for relayed_via_ingest
    if relayed_via_ingest and CONFIDENCE_RANK[conf] > CONFIDENCE_RANK["MEDIUM"]:
        conf = "MEDIUM"
    return verdict, conf, rule


def compute_overall_confidence(claims: list[dict[str, Any]]) -> str:
    substantive = [c for c in claims if c.get("claim_role") == "substantive"]
    pool = substantive if substantive else claims
    if not pool:
        return "LOW_UNVERIFIED"
    min_rank = min(CONFIDENCE_RANK.get(str(c.get("confidence", "LOW_UNVERIFIED")), 0) for c in pool)
    for name, rank in CONFIDENCE_RANK.items():
        if rank == min_rank:
            return name
    return "LOW_UNVERIFIED"
