"""Context-budget thermostat, spill-file guard, bounded read-window protection, and UTF-8 safe streams.

Pure Python stdlib (zero external dependencies). Designed to prevent autonomous agent
context blowups, enforce worker context ceilings, and avoid Windows legacy codepage
(cp1251/cp1252) stdout crashes when emitting structured JSON responses.
"""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from typing import Any

SPILL_FILE_RE = re.compile(
    r"(\.system_generated[\\/]steps[\\/].*output\.txt$|"
    r"\.system_generated[\\/]tasks[\\/].*\.log$|"
    r"\.system_generated[\\/]logs[\\/]transcript(_full)?\.jsonl$)",
    re.IGNORECASE,
)

MEDIA_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".svg",
        ".pdf",
        ".mp4",
        ".mov",
        ".webm",
        ".avi",
        ".mkv",
        ".wav",
        ".mp3",
        ".ogg",
        ".flac",
        ".m4a",
    }
)

WORKER_CAP_DENY_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "run_command",
        "bash",
        "command",
        "search_web",
        "web_search",
        "grep_search",
        "find_by_name",
        "list_dir",
        "read_url_content",
        "read_url",
        "read_browser_page",
        "webview_browser",
    }
)

DEFAULT_SPILL_MAX_LINES = 80
DEFAULT_READ_CLAMP_MIN_BYTES = 15_360
DEFAULT_READ_DENY_MIN_BYTES = 40_960
DEFAULT_READ_CLAMP_END_LINE = 160
DEFAULT_READ_MAX_EXPLICIT_WINDOW = 300

DEFAULT_SOFT_CTX = 120_000
DEFAULT_HARD_CTX = 160_000
DEFAULT_EMERGENCY_CTX = 300_000
DEFAULT_WORKER_WARN_CTX = 80_000
DEFAULT_WORKER_CAP_CTX = 110_000
DEFAULT_WORKER_CAP_MAX_RETRIES = 2


def ensure_utf8_streams() -> None:
    """Safely reconfigure stdout/stderr to UTF-8 with replacement on Windows legacy codepages."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass


def is_spill_file(path: str | Path) -> bool:
    """Return True if ``path`` points to a spilled tool output, task log, or transcript file."""
    return bool(SPILL_FILE_RE.search(str(path or "")))


def is_media_file(path: str | Path) -> bool:
    """Return True for binary media/document extensions exempt from line-window guards."""
    return Path(str(path or "")).suffix.lower() in MEDIA_EXTS


def evaluate_read_window(
    path: str | Path,
    *,
    start_line: int | None = None,
    end_line: int | None = None,
    byte_offset: int = 0,
    file_size_bytes: int | None = None,
    spill_max_lines: int = DEFAULT_SPILL_MAX_LINES,
    clamp_min_bytes: int = DEFAULT_READ_CLAMP_MIN_BYTES,
    deny_min_bytes: int = DEFAULT_READ_DENY_MIN_BYTES,
    clamp_end_line: int = DEFAULT_READ_CLAMP_END_LINE,
    max_explicit_window: int = DEFAULT_READ_MAX_EXPLICIT_WINDOW,
) -> dict[str, Any]:
    """Evaluate a file-read request for spill-file protection and bounded window clamping.

    Returns a structured dict with ``decision`` in ``{"allow", "clamp", "deny"}``,
    optional ``overwrite`` (``{"StartLine", "EndLine"}``), and ``reason``.
    """
    raw_path = str(path or "").strip()
    if not raw_path:
        return {"decision": "allow", "reason": "empty_path", "overwrite": None}

    if is_spill_file(raw_path):
        window_ok = (
            start_line is not None
            and end_line is not None
            and start_line >= 1
            and end_line >= start_line
            and (end_line - start_line + 1) <= spill_max_lines
            and byte_offset == 0
        )
        if not window_ok:
            return {
                "decision": "deny",
                "reason": (
                    f"spill_file_blocked: direct full read of spilled output/log/transcript denied; "
                    f"pass explicit StartLine/EndLine (<={spill_max_lines} lines) or filter externally."
                ),
                "overwrite": None,
            }
        return {"decision": "allow", "reason": "spill_bounded_ok", "overwrite": None}

    p = Path(raw_path)
    if is_media_file(p) or p.name.lower() == "skill.md":
        return {"decision": "allow", "reason": "exempt_file", "overwrite": None}

    if file_size_bytes is None:
        try:
            file_size_bytes = p.stat().st_size if p.is_file() else 0
        except OSError:
            file_size_bytes = 0

    if byte_offset != 0 or file_size_bytes <= 0:
        return {"decision": "allow", "reason": "ok", "overwrite": None}

    unbounded = start_line is None and end_line is None
    too_wide = (
        start_line is not None
        and end_line is not None
        and start_line >= 1
        and end_line >= start_line
        and (end_line - start_line + 1) > max_explicit_window
    )

    if unbounded and file_size_bytes > deny_min_bytes:
        return {
            "decision": "deny",
            "reason": (
                f"large_file_unbounded: file is {file_size_bytes // 1024} KB (>{deny_min_bytes // 1024} KB); "
                f"locate symbols first and re-read with an explicit StartLine/EndLine (<={max_explicit_window} lines)."
            ),
            "overwrite": None,
        }
    if unbounded and file_size_bytes > clamp_min_bytes:
        return {
            "decision": "clamp",
            "reason": f"clamped_unbounded_read_to_{clamp_end_line}_lines",
            "overwrite": {"StartLine": 1, "EndLine": clamp_end_line},
        }
    if too_wide and file_size_bytes > clamp_min_bytes and start_line is not None:
        clamped_end = start_line + max_explicit_window - 1
        return {
            "decision": "clamp",
            "reason": f"clamped_explicit_window_to_{max_explicit_window}_lines",
            "overwrite": {"StartLine": start_line, "EndLine": clamped_end},
        }
    return {"decision": "allow", "reason": "ok", "overwrite": None}


def evaluate_context_thermostat(
    ctx_tokens: int,
    *,
    is_worker: bool = False,
    soft_limit: int = DEFAULT_SOFT_CTX,
    hard_limit: int = DEFAULT_HARD_CTX,
    emergency_limit: int = DEFAULT_EMERGENCY_CTX,
    worker_warn: int = DEFAULT_WORKER_WARN_CTX,
    worker_cap: int = DEFAULT_WORKER_CAP_CTX,
    tool_name: str | None = None,
    retries_used: int = 0,
    max_worker_retries: int = DEFAULT_WORKER_CAP_MAX_RETRIES,
) -> dict[str, Any]:
    """Evaluate live token context pressure and enforce the worker ceiling circuit breaker."""
    tokens = max(0, int(ctx_tokens))
    k = round(tokens / 1000.0)

    if is_worker:
        if tokens >= worker_cap:
            is_exploration = bool(tool_name and tool_name in WORKER_CAP_DENY_TOOLS)
            if is_exploration:
                if retries_used >= max_worker_retries:
                    return {
                        "band": "worker_cap_hard",
                        "decision": "deny",
                        "hard_blocked": True,
                        "ctx_tokens": tokens,
                        "retries_remaining": 0,
                        "message": (
                            f"Worker exceeded {worker_cap // 1000}k ceiling ({k}k tokens) and exhausted "
                            f"{max_worker_retries}-retry verification budget; finalize and report done."
                        ),
                    }
                return {
                    "band": "worker_cap",
                    "decision": "deny",
                    "hard_blocked": False,
                    "ctx_tokens": tokens,
                    "retries_remaining": max_worker_retries - retries_used,
                    "message": (
                        f"Worker exceeded {worker_cap // 1000}k ceiling ({k}k tokens); stop new exploration "
                        f"and hand off findings."
                    ),
                }
            return {
                "band": "worker_cap",
                "decision": "warn",
                "hard_blocked": False,
                "ctx_tokens": tokens,
                "retries_remaining": max(0, max_worker_retries - retries_used),
                "message": f"Worker at {k}k tokens (>={worker_cap // 1000}k ceiling); complete and return.",
            }
        if tokens >= worker_warn:
            return {
                "band": "worker_warn",
                "decision": "warn",
                "hard_blocked": False,
                "ctx_tokens": tokens,
                "retries_remaining": max(0, max_worker_retries - retries_used),
                "message": f"Worker approaching ceiling ({k}k / {worker_cap // 1000}k tokens); keep reads bounded.",
            }
        return {
            "band": "green",
            "decision": "allow",
            "hard_blocked": False,
            "ctx_tokens": tokens,
            "retries_remaining": max(0, max_worker_retries - retries_used),
            "message": "ok",
        }

    if tokens >= emergency_limit:
        return {
            "band": "emergency",
            "decision": "warn",
            "hard_blocked": False,
            "ctx_tokens": tokens,
            "message": (
                f"Context critical ({k}k tokens >= {emergency_limit // 1000}k); "
                "compact or hand off immediately."
            ),
        }
    if tokens >= hard_limit:
        return {
            "band": "red",
            "decision": "warn",
            "hard_blocked": False,
            "ctx_tokens": tokens,
            "message": f"Context high ({k}k tokens >= {hard_limit // 1000}k); plan compaction/handoff.",
        }
    if tokens >= soft_limit:
        return {
            "band": "yellow",
            "decision": "warn",
            "hard_blocked": False,
            "ctx_tokens": tokens,
            "message": f"Context elevated ({k}k tokens >= {soft_limit // 1000}k); keep reads bounded.",
        }
    return {
        "band": "green",
        "decision": "allow",
        "hard_blocked": False,
        "ctx_tokens": tokens,
        "message": "ok",
    }


def load_owner_disable_policy(
    policy_path: str | Path,
    *,
    key: str = "disabled",
    now: float | None = None,
) -> dict[str, Any] | None:
    """Fail-closed loader for time-bounded owner override policies.

    Rejects symlinks, malformed JSON, missing/expired ``expires_at``, or missing ``reason``.
    """
    p = Path(policy_path)
    ts = time.time() if now is None else float(now)
    try:
        if not p.is_file() or p.is_symlink():
            return None
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or data.get(key) is not True:
            return None
        exp = data.get("expires_at")
        if exp is None or isinstance(exp, bool) or float(exp) <= ts:
            return None
        reason = str(data.get("reason") or "").strip()
        if not reason:
            return None
        return data
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return None
