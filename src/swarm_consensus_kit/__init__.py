"""Zero-LLM swarm heartbeat sensor and orthogonal multi-plane consensus verification."""

from __future__ import annotations

from swarm_consensus_kit.cli import main
from swarm_consensus_kit.consensus import (
    DEFAULT_PROFILES,
    PROTOCOL,
    RC_MAP,
    VERDICT_COMPROMISED,
    VERDICT_DIVERGENT,
    VERDICT_INSUFFICIENT,
    VERDICT_OK,
    evaluate_observations,
)
from swarm_consensus_kit.heartbeat import (
    SENSOR_VERSION,
    classify_message,
    evaluate_trigger,
    run_tick,
    scan_swarms,
)
from swarm_consensus_kit.isolation import (
    DEFAULT_MAX_EVIDENCE_BYTES,
    attribute_remarks_to_swarms,
    build_single_swarm_packet,
    compact_packet_evidence,
    defect_priority_key,
    fence_untrusted_evidence,
    filter_remarks_for_swarm,
    split_isolated_packets,
)

__version__ = "0.2.0"

__all__ = [
    "DEFAULT_MAX_EVIDENCE_BYTES",
    "DEFAULT_PROFILES",
    "PROTOCOL",
    "RC_MAP",
    "SENSOR_VERSION",
    "VERDICT_COMPROMISED",
    "VERDICT_DIVERGENT",
    "VERDICT_INSUFFICIENT",
    "VERDICT_OK",
    "__version__",
    "attribute_remarks_to_swarms",
    "build_single_swarm_packet",
    "classify_message",
    "compact_packet_evidence",
    "defect_priority_key",
    "evaluate_observations",
    "evaluate_trigger",
    "fence_untrusted_evidence",
    "filter_remarks_for_swarm",
    "main",
    "run_tick",
    "scan_swarms",
    "split_isolated_packets",
]
