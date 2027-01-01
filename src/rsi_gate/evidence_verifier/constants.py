"""Constants and enums for live-evidence-verifier (spec v4.3)."""

from __future__ import annotations

import ipaddress
from pathlib import Path

REPORT_SCHEMA = "live_evidence.report.v4.3"
TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parent.parent
CONFIG_DIR = TOOL_DIR / "config"
DEFAULT_RUNS_ROOT = REPO_ROOT / "artifacts" / "live-evidence-verifier" / "runs"
DEFAULT_DB_DIR = REPO_ROOT / "artifacts" / "live-evidence-verifier" / "db"
DEFAULT_FIXTURES_DIR = TOOL_DIR / "fixtures"
DEFAULT_DENYLIST_PATH = REPO_ROOT / "lab" / "agentops_private_denylist.local.json"
OPSEC_GATE_SCRIPT = REPO_ROOT / "integrity_observability" / "public_opsec_gate.py"

# 21 CoverageStatus codes (Appendix B.1)
COVERAGE_STATUSES: tuple[str, ...] = (
    "OBSERVED_LIVE",
    "OBSERVED_SNAPSHOT_LAGGED",
    "PARTIAL_COVERAGE",
    "TIMEOUT",
    "ERROR",
    "RATE_LIMITED",
    "BLOCKED_AUTH",
    "BLOCKED_CHALLENGE",
    "BLOCKED_PAYWALL",
    "BLOCKED_ROBOTS",
    "BLOCKED_EGRESS_POLICY",
    "BUDGET_EXCEEDED",
    "OPTIONAL_UNCONFIGURED",
    "SKIPPED_INSUFFICIENT_SAMPLE",
    "UNVERIFIED_OCR",
    "DELETED_OR_NOT_FOUND",
    "REMOVED_AFTER_PUBLICATION",
    "SUSPENDED",
    "PROTECTED",
    "INDEX_STALE",
    "PRIVATE_UNOBSERVABLE",
)
COVERAGE_STATUS_SET = frozenset(COVERAGE_STATUSES)

STATUS_DETAILS = frozenset({"OBSERVED_EMPTY_IN_WINDOW", "NO_ACTORS", "PARTIAL_OEMBED"})
ERROR_CODES = frozenset({
    "WAF_403",
    "no_go_receipt",
    "disabled_by_default",
    "egress_disabled_pre_dns",
    "robots_denied",
    "timeout",
    "bomb_guard",
    "xxe_guard",
    "parse_error",
    "rate_limited",
})
RECHECK_STATUSES = frozenset({
    "STILL_LIVE",
    "MODIFIED",
    "DELETED_OR_NOT_FOUND",
    "REMOVED_AFTER_PUBLICATION",
    "SUSPENDED",
    "PROTECTED",
    "BLOCKED_AUTH",
    "BLOCKED_CHALLENGE",
    "BLOCKED_PAYWALL",
    "BLOCKED_ROBOTS",
    "BLOCKED_EGRESS_POLICY",
    "OPTIONAL_UNCONFIGURED",
    "BUDGET_EXCEEDED",
    "TIMEOUT",
    "RATE_LIMITED",
    "ERROR",
    "PURGED_BY_REQUEST",
})
EGRESS_PROFILES = frozenset({
    "disabled_for_sensitive_regions",
    "vpn_verified",
    "public_direct",
})
GATED_SCOPES = frozenset({
    "x_api_v2",
    "x_browser_inspect",
    "public_direct",
    "t_me_public",
    "cn_social_opt",
})
OPTIONAL_ADAPTERS = frozenset({
    "x_api_v2",
    "x_browser_inspect",
    "bsky_public",
    "t_me_public",
    "cn_social_opt",
})
CLAIM_ROLES = frozenset({"registry_identity", "substantive", "context"})
VERDICTS = frozenset({"SUPPORTED", "REFUTED", "UNVERIFIED", "CONFLICTED", "REGISTRY_NOT_LISTED"})
CONFIDENCE_LEVELS = ("LOW_UNVERIFIED", "MEDIUM", "HIGH")
CONFIDENCE_RANK = {name: idx for idx, name in enumerate(CONFIDENCE_LEVELS)}

# Exit code precedence: 2 > 3 > 4 > 1 > 0
EXIT_PRECEDENCE = {2: 50, 3: 40, 4: 30, 1: 20, 0: 10}


def merge_exit_code(current: int, candidate: int) -> int:
    return candidate if EXIT_PRECEDENCE[candidate] > EXIT_PRECEDENCE[current] else current


# Time & size limits
INDEX_STALE_SECONDS = 172800
FUTURE_SKEW_CLAMP_S = 300
RESERVE_S = 3
FAST_BUDGET_S = 15.0
FULL_BUDGET_S = 90.0
PER_HOST_BUDGET_S = 15.0
GDELT_FULL_BUDGET_S = 25.0
GDELT_MIN_STEP_S = 5.0
GDELT_FULL_MAX_REQ = 4
GDELT_FAST_MAX_REQ = 1
MAX_REDIRECTS = 3

STRICT_JSON_MAX_BYTES = 5 * 1024 * 1024
STRICT_JSON_MAX_DEPTH = 16
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1

NON_TSV_MAX_COMPRESSED = 2 * 1024 * 1024
NON_TSV_MAX_DECOMPRESSED = 2 * 1024 * 1024
RATIO_LIMIT = 25
NON_TSV_RATIO_FLOOR = 64 * 1024
MAX_GZIP_MEMBERS = 16
ROBOTS_MAX_BYTES = 500 * 1024

CN_MAX_SHARDS = 32
CN_MAX_COMPRESSED = 1024 * 1024 * 1024
CN_MAX_DECOMPRESSED_FILE = 4 * 1024 * 1024 * 1024
CN_MAX_DECOMPRESSED_DUMP = 6 * 1024 * 1024 * 1024
CN_RATIO_FLOOR = 1024 * 1024
CN_LINE_MAX_BYTES = 64 * 1024
CN_FIELD_MAX_BYTES = 32768
CN_DB_MAX_BYTES = int(1.5 * 1024 * 1024 * 1024)
EVIDENCE_DB_MAX_BYTES = 512 * 1024 * 1024

IMAGE_MAX_BYTES = 16 * 1024 * 1024
IMAGE_MAX_PIXELS = 16_000_000

X_API_POST_MICRO_USD = 5000
X_API_PROFILE_MICRO_USD = 10000
X_API_DAILY_CAP_MICRO_USD = 2_000_000

SNOWFLAKE_EPOCH_MS = 1288834974657

RESERVED_WIN_DEVICES = frozenset(
    {
        "CON",
        "CONIN$",
        "CONOUT$",
        "PRN",
        "AUX",
        "NUL",
        "CLOCK$",
    }
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {"COM\u00b9", "COM\u00b2", "COM\u00b3", "LPT\u00b9", "LPT\u00b2", "LPT\u00b3"}
)

DENIED_IP_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("::ffff:0:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

# GDELT DOC 2.0 language codes verified outside base 65 (marked OPTIONAL_UNCONFIGURED)
GDELT_UNSUPPORTED_LANGS = frozenset({"tgk", "uig"})
GDELT_LANG_BY_SCRIPT = {
    "en-Latn": "eng",
    "ru-Cyrl": "rus",
    "zh-Hans": "zho",
    "zh-Hant": "zho",
    "kk-Cyrl": "kaz",
    "kk-Arab": "kaz",
    "ky-Cyrl": "kir",
    "ug-Arab": "uig",
    "tg-Cyrl": "tgk",
}

DEFAULT_EXPECTED_LATENCY_S = {
    "official_registries": 86400,
    "official_health": 172800,
    "regional_official_gov": 14400,
    "regional_press_gdelt": 14400,
    "community_notes": 86400,
}

# Explicit extra invisible codepoints beyond unicodedata.category == 'Cf'
EXTRA_INVISIBLE_CODEPOINTS = frozenset(
    {0x2028, 0x2029, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x3164, 0xFFA0}
    | set(range(0x180B, 0x1810))
    | set(range(0xFE00, 0xFE10))
    | set(range(0xE0100, 0xE01F0))
)
