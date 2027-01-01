#!/usr/bin/env python3
"""Pattern C Zero-Waste Shadow Compactor for Workstation IDE-Host.

Pure Python stdlib sensor + lazy capsule pre-builder + on-demand conversation rotator:
  - `--scan`: Zero-LLM scanner over token-guard state files. For eligible idle main
    chats (`not is_swarm_worker`, `ctx >= 160k`, `180s <= idle <= 3600s`), checks
    safety guards (active swarm workers, unanswered ask_question, LS runState/flags),
    builds a sanitized <=14KB transcript digest, and pre-builds an atomic handoff
    capsule (`workstation.shadow_capsule.v1`) via an optional local review endpoint
    with deterministic zero-LLM extractive fallback.
    NEVER speculatively calls `CreateConversation`.
  - `--rotate <cid>`: Loads or builds a capsule and rotates into a fresh `[cont]`
    conversation via sanctioned `ConversationService/CreateConversation` (optionally
    archiving the old conversation), printing compact JSON with zero token leakage.

Killswitches:
  - Env `WORKSTATION_TOKEN_GUARD_OFF=1` or `WORKSTATION_SHADOW_COMPACT_OFF=1`
  - Sentinel files `<state_dir>/DISABLED` or `<state_dir>/SHADOW_COMPACT_DISABLED`
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime
import hashlib
import hmac
import http.client
import json
import math
import os
import re
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl

SCHEMA_VERSION = "workstation.shadow_capsule.v1"

DEFAULT_STATE_DIR = Path.home() / ".gemini" / "ide_host" / "tmp" / "token-guard"
DEFAULT_BRAIN_DIR = Path.home() / ".gemini" / "ide_host" / "brain"
DEFAULT_ARTIFACTS_DIR = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd())) / "artifacts" / "token-guard"
DEFAULT_NEON_URL = os.environ.get("INTEGRITY_REVIEW_URL", "http://127.0.0.1:8782/api/qa/review")
DEFAULT_TOKEN_FILE = Path(os.environ.get("INTEGRITY_WORKSPACE", os.getcwd())) / "artifacts" / "kahn-bridge" / "studio_api.token"

DEFAULT_MIN_CTX = 160_000
DEFAULT_MIN_IDLE = 180
DEFAULT_MAX_IDLE = 3600
DEFAULT_ACTIVE_MIN_CTX = 220_000
DEFAULT_ACTIVE_MIN_IDLE = 10
DEFAULT_DIGEST_MAX_BYTES = 14 * 1024
IDEMPOTENT_CTX_DELTA = 5_000
IDEMPOTENT_TTL_SEC = 1200

NEON_MODEL = "4 Neon"
NEON_REASONING = "medium"
NEON_TIMEOUT_S = 90
LS_TIMEOUT_S = 8

CAPSULE_RUBRIC = [
    "HANDOFF SYNTHESIS MODE (NOT a code review): put the complete 5-section markdown handoff capsule into JSON field 'summary' and return verdict='PASS', score=100, findings=[].",
    "Required sections inside summary: ## Goal, ## Completed & Verified State, ## Key Files & Identifiers, ## Open Next Steps, ## Constraints.",
    "Preserve owner rule #13059 (interactive cards via ask_question with one Recommended option) and never include secrets, tokens, keys, or raw XML metadata.",
    "Keep under 900 words, factual, and strictly grounded in the transcript digest — never critique or grade the digest.",
]

CAPSULE_SYNTHESIS_HEADER = (
    "MODE: CONVERSATION HANDOFF SYNTHESIS (NOT A CODE REVIEW OR QA AUDIT).\n"
    "Ignore the generic QA Review framing above. Do NOT review, grade, or critique the transcript digest below.\n"
    "Your ONLY task is to synthesize a concise, factual markdown handoff capsule so a fresh IDE-Host chat "
    "can seamlessly resume the work below with zero lost decisions or state.\n\n"
    "Put the COMPLETE markdown capsule inside the JSON \"summary\" string (escape newlines as \\n), and return:\n"
    "{\"verdict\":\"PASS\",\"score\":100,\"summary\":\"<COMPLETE MARKDOWN CAPSULE>\",\"findings\":[]}\n\n"
    "Required markdown sections inside \"summary\" (preserve exact Russian/English technical terms, EV/task IDs, "
    "file paths, commit/file SHAs, metrics, and owner decisions from the transcript):\n"
    "## Goal\n"
    "## Completed & Verified State\n"
    "## Key Files & Identifiers\n"
    "## Open Next Steps\n"
    "## Constraints\n\n"
    "Rules:\n"
    "- Stay strictly grounded in the transcript digest below; never invent facts.\n"
    "- Keep under 900 words; preserve owner rule #13059 (interactive ask_question cards with 1 Recommended option).\n"
    "- Never include secrets, tokens, passwords, or raw XML tags.\n"
    "- Do NOT output a QA critique, review findings, or meta-commentary about the transcript format.\n\n"
    "=== TRANSCRIPT DIGEST ===\n"
)

_CAPSULE_SECTION_RE = re.compile(
    r"(?im)^##\s+(?:goal|completed|key\s+files|open\s+next\s+steps|next\s+steps|constraints)\b"
)

_QA_CRITIQUE_MARKERS: tuple[str, ...] = (
    "submitted diff",
    "diff/artifact",
    "raw, truncated conversation transcript",
    "missing all five required sections",
    "rather than the requested markdown handoff capsule",
    "prevents verification of task completion",
    "cannot be verified as a handoff",
    "not a valid handoff capsule",
)

_TRIVIAL_PINGS: frozenset[str] = frozenset(
    {
        "term", "tick", "term", "ok", "term", "yes", "go", "term", "term", "ping",
        "term", "continue", "term", "next", "term", "term", "+", "1",
    }
)

# Secret redaction patterns (order matters: blocks & specific prefixes first;
# aligned with kahn-bridge/policy.py so sanitized payloads never trigger HTTP 400 SecretViolation)
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"(?i)\b(?:proxy-)?authorization\s*:\s*[^\r\n]+"),
        "[REDACTED_AUTH_HEADER]",
    ),
    (
        re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^\r\n]{16,}"),
        "[REDACTED_COOKIE_HEADER]",
    ),
    (
        re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
        r"\1 <REDACTED>",
    ),
    (
        re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
        "[REDACTED_AUTH_URL]@",
    ),
    (
        re.compile(
            r"(?i)\b(?:password|secret|key|community)\s+[0-9]\s+\S+|\bsnmp-server\s+community\s+\S+|"
            r"\busername\s+\S+\s+(?:password|secret)\s+\S+|\benable\s+(?:password|secret)\s+\S+"
        ),
        "[REDACTED_DEVICE_SECRET]",
    ),
    (
        re.compile(
            r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,}|"
            r"gh[pousr]_[A-Za-z0-9]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|"
            r"\d{8,10}:AA[A-Za-z0-9_-]{30,}|"
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        ),
        "[REDACTED_KEY]",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|"
            r"api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key|"
            r"csrf[_-]?token|x-ide_host-csrf-token|x-control-studio-token|x-arbiter-token|workstation_arbiter_supervisor_token|credential)s?)"
            r"([\"']?)\s*([:=])\s*\"([^\"\r\n]+)\""
        ),
        r'\1\2\3"<REDACTED>"',
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|"
            r"api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key|"
            r"csrf[_-]?token|x-ide_host-csrf-token|x-control-studio-token|x-arbiter-token|workstation_arbiter_supervisor_token|credential)s?)"
            r"([\"']?)\s*([:=])\s*'([^'\r\n]+)'"
        ),
        r"\1\2\3'<REDACTED>'",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.-]*(?:password|passwd|passphrase|pwd|secret|token|"
            r"api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key|"
            r"csrf[_-]?token|x-ide_host-csrf-token|x-control-studio-token|x-arbiter-token|workstation_arbiter_supervisor_token|credential)s?)"
            r"([\"']?)\s*([:=])\s*([^\s\"',;}{\r\n]+)"
        ),
        r"\1\2\3<REDACTED>",
    ),
]

_TERMINAL_SWARM_STATES: frozenset[str] = frozenset(
    {"killed", "completed", "done", "exited", "finished", "stopped", "failed", "cancelled", "canceled"}
)

DEFAULT_PINNED_MODEL = "gemini-4-neon-high"
ALLOWED_MODELS: frozenset[str] = frozenset(
    {
        "gemini-helium-xhigh",
        "gemini-helium-high",
        "gemini-helium-medium",
        "gemini-helium-low",
        "gemini-4-neon-xhigh",
        "gemini-4-neon-high",
        "gemini-4-neon-medium",
        "gemini-4-neon-low",
        "claude-sonnet-5-5-high",
        "claude-sonnet-5-5-medium",
        "claude-sonnet-5-5-low",
        "claude-opus-5-5-high",
        "claude-opus-5-5-medium",
        "claude-opus-5-5-low",
    }
)
BANNED_MODEL_SUBSTRS: tuple[str, ...] = (
    "carbon",
    "hydrogen",
    "flash",
    "auto",
    "2.0",
    "2.5",
    "3.0",
    "3.5",
    "3.8",
    "orchestrator",
)


def _load_agy_rotate_helper() -> Any:
    """Load sibling agy_rotate module for shared model validation and inheritance helpers."""
    mod = sys.modules.get("agy_rotate")
    if mod is not None:
        return mod
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    try:
        import agy_rotate as _ar  # type: ignore[import-not-found]
        return _ar
    except Exception:
        return None


def _validate_pinned_model(model: str | None) -> tuple[bool, str, str]:
    """Fail-closed model allowlist delegating to agy_rotate.validate_model_id when available."""
    if model is None:
        return True, DEFAULT_PINNED_MODEL, "default"
    if not isinstance(model, str):
        return False, "", "invalid_model_type"
    if any(ch in model for ch in ("\r", "\n", "\x00", "\t")):
        return False, "", "invalid_model_control_chars"
    raw = model.strip()
    if not raw or raw.lower() == "auto":
        return True, DEFAULT_PINNED_MODEL, "default"
    ar = _load_agy_rotate_helper()
    if ar is not None and hasattr(ar, "validate_model_id"):
        ok_m, valid_m, err_m = ar.validate_model_id(raw)
        if not ok_m:
            return False, "", err_m
        if valid_m in ALLOWED_MODELS:
            return True, valid_m, "ok"
        return False, "", f"model_not_in_allowlist:{valid_m}"
    low = raw.lower()
    for bad in BANNED_MODEL_SUBSTRS:
        if bad in low:
            return False, "", f"banned_model_family:{bad}"
    if raw not in ALLOWED_MODELS:
        return False, "", f"model_not_in_allowlist:{raw}"
    return True, raw, "ok"


def _resolve_compactor_model(
    explicit_model: str,
    *,
    tpath: Path,
    brain_dir: Path,
    st_data: dict[str, Any],
) -> tuple[bool, str, str, dict[str, Any]]:
    """Resolve target model via shared agy_rotate inheritance helper (explicit -> transcript -> state -> default)."""
    ar = _load_agy_rotate_helper()
    eff_explicit = "" if explicit_model.strip().lower() == "auto" else explicit_model
    parent_raw: str | None = None
    symlink_blocked = False
    if ar is not None and hasattr(ar, "_has_symlink_component") and hasattr(ar, "_read_transcript_stats"):
        try:
            tpath_safe = (
                not ar._has_symlink_component(tpath, brain_dir)
                and tpath.resolve().is_relative_to(brain_dir.resolve())
            )
            if tpath_safe and tpath.is_file():
                tstats = ar._read_transcript_stats(tpath)
                cand = str(tstats.get("last_done_model") or "")
                if cand:
                    parent_raw = cand
            elif not tpath_safe:
                symlink_blocked = True
        except Exception:
            symlink_blocked = True
    if not parent_raw:
        st_model = str(st_data.get("last_model_name") or "").strip()
        if st_model:
            parent_raw = st_model

    if ar is not None and hasattr(ar, "resolve_inherited_model"):
        mres = ar.resolve_inherited_model(
            explicit_model=(eff_explicit if eff_explicit else None),
            parent_raw_model=parent_raw,
            default_model=DEFAULT_PINNED_MODEL,
            transcript_symlink_blocked=symlink_blocked,
        )
        if not mres.get("ok"):
            return False, "", str(mres.get("error") or "invalid_model"), mres
        return True, str(mres["resolved_model"]), "ok", mres

    if eff_explicit:
        ok_m, pinned, err_m = _validate_pinned_model(eff_explicit)
        return ok_m, pinned, err_m, {"resolved_model": pinned, "model_resolution_source": "explicit"}
    ok_p, pinned_p, _ = _validate_pinned_model(parent_raw)
    if ok_p and parent_raw:
        return True, pinned_p, "ok", {"resolved_model": pinned_p, "model_resolution_source": "inherited_from_parent"}
    return True, DEFAULT_PINNED_MODEL, "default", {
        "resolved_model": DEFAULT_PINNED_MODEL,
        "model_resolution_source": "fallback_default",
    }


@contextmanager
def _rotation_lock(state_dir: Path, clean_cid: str, timeout_s: float = 15.0) -> Iterator[None]:
    """Exclusive cross-process per-CID rotation lock preventing duplicate CreateConversation races."""
    lock_dir = state_dir / ".rotate_locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    lock_path = lock_dir / f"{_safe_cid(clean_cid)}.lock"
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOINHERIT"):
        flags |= os.O_NOINHERIT
    fd = os.open(str(lock_path), flags, 0o600)
    acquired = False
    deadline = time.monotonic() + max(0.5, float(timeout_s))
    try:
        while True:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"rotation_lock_timeout:{clean_cid}")
                time.sleep(0.05)
        yield
    finally:
        if acquired:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass

_FILE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\[^\s\"'<>|`]+|/(?:home|etc|var|opt|srv|root|usr)/[^\s\"'<>|`]+)"
)


def _utc_iso(ts: float | None = None) -> str:
    dt = datetime.datetime.fromtimestamp(time.time() if ts is None else ts, tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


_VALID_CID_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z")


def _safe_cid(cid: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", str(cid or "default"))[:96]
    return cleaned or "default"


def _validate_cid(cid: str) -> str:
    """Strictly validate conversation id before joining under brain_dir."""
    raw = str(cid or "")
    if (
        not raw
        or len(raw) > 128
        or ".." in raw
        or "/" in raw
        or "\\" in raw
        or ":" in raw
        or raw in (".", "..")
        or not _VALID_CID_RE.fullmatch(raw)
    ):
        raise ValueError(f"invalid cid: {raw!r}")
    return raw


def _resolve_brain_path(brain_dir: Path, cid: str, *rel_parts: str) -> Path:
    """Resolve brain_dir/<cid>/<rel_parts> with strict cid validation and containment."""
    clean_cid = _validate_cid(cid)
    base = brain_dir.resolve()
    cid_root = (base / clean_cid).resolve()
    if not cid_root.is_relative_to(base):
        raise ValueError(f"cid path escapes brain_dir: {cid!r}")
    target = cid_root.joinpath(*rel_parts).resolve()
    if not target.is_relative_to(cid_root):
        raise ValueError(f"cid path escapes cid root: {cid!r}")
    return target


def _load_agy_rotate_helper() -> Any:
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import agy_rotate  # type: ignore
    return agy_rotate


def is_disabled(state_dir: Path = DEFAULT_STATE_DIR) -> bool:
    ar = _load_agy_rotate_helper()
    return bool(
        ar._is_owner_disable_policy_active(
            state_dir,
            policy_keys=("disabled", "shadow_compact_disabled"),
            env_keys=("WORKSTATION_TOKEN_GUARD_OFF", "WORKSTATION_SHADOW_COMPACT_OFF"),
            sentinel_files=("DISABLED", "SHADOW_COMPACT_DISABLED"),
        )
    )


def redact_secrets(text: str, extra_secrets: list[str] | None = None) -> str:
    if not text:
        return ""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 6:
                out = out.replace(secret, "[REDACTED]")
    return out


def _scrub_obj(obj: Any, extra_secrets: list[str] | None = None) -> Any:
    if isinstance(obj, str):
        return redact_secrets(obj, extra_secrets)
    if isinstance(obj, list):
        return [_scrub_obj(x, extra_secrets) for x in obj]
    if isinstance(obj, dict):
        return {k: _scrub_obj(v, extra_secrets) for k, v in obj.items()}
    return obj


def _truncate_utf8(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= max_bytes:
        return text
    marker = "\n...[TRUNCATED]..."
    marker_len = len(marker.encode("utf-8"))
    if max_bytes <= marker_len:
        return raw[:max_bytes].decode("utf-8", errors="ignore")
    keep = max(0, max_bytes - marker_len)
    return raw[:keep].decode("utf-8", errors="ignore") + marker


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".sc.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    if os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            if path.resolve().is_relative_to(DEFAULT_ARTIFACTS_DIR.resolve()):
                return
        except OSError:
            pass
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)


def capsule_path(state_dir: Path, cid: str) -> Path:
    return state_dir / "capsules" / f"{_safe_cid(cid)}.json"


MAX_CAPSULE_FILE_BYTES = 2 * 1024 * 1024


def _capsule_hmac_key(state_dir: Path, *, create: bool = False) -> bytes | None:
    """Host-local 32-byte secret key for authenticating capsule provenance envelopes (atomic link publish)."""
    key_path = state_dir / ".capsule_hmac.key"
    try:
        if key_path.is_file():
            raw = key_path.read_bytes().strip()
            if len(raw) >= 32:
                return raw[:64]
            return None
        if not create:
            return None
        import secrets as _secrets
        state_dir.mkdir(parents=True, exist_ok=True)
        key = _secrets.token_hex(32).encode("ascii")
        tmp = key_path.with_name(f".capsule_hmac.{os.getpid()}.{_secrets.token_hex(4)}.tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(str(tmp), flags, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
            try:
                os.link(str(tmp), str(key_path))
                return key
            except FileExistsError:
                raw = key_path.read_bytes().strip()
                return raw[:64] if len(raw) >= 32 else None
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
    except OSError:
        return None


def _compute_capsule_envelope_mac(record: dict[str, Any], key: bytes) -> str:
    canonical = json.dumps(
        {
            "schema": record.get("schema"),
            "taint_policy": record.get("taint_policy"),
            "conversation_id": record.get("conversation_id"),
            "source": record.get("source"),
            "ctx_tokens": record.get("ctx_tokens"),
            "built_ts": record.get("built_ts"),
            "title_hint": record.get("title_hint"),
            "digest_bytes": record.get("digest_bytes"),
            "digest_sha256": record.get("digest_sha256"),
            "capsule_sha256": record.get("capsule_sha256"),
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8", errors="replace")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def load_capsule(state_dir: Path, cid: str) -> dict[str, Any] | None:
    p = capsule_path(state_dir, cid)
    if not p.is_file():
        return None
    try:
        key = _capsule_hmac_key(state_dir, create=False)
        if key is None:
            return None
        with p.open("rb") as fh:
            raw = fh.read(MAX_CAPSULE_FILE_BYTES + 1)
        if len(raw) > MAX_CAPSULE_FILE_BYTES:
            return None
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            return None
        if not verify_capsule_provenance(data, expected_cid=cid, hmac_key=key):
            return None
        return data
    except Exception:
        return None


def _read_tail_bytes(path: Path, max_bytes: int = 65536) -> str:
    try:
        if not path.is_file() or max_bytes <= 0:
            return ""
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            start = max(0, size - max_bytes)
            fh.seek(start)
            raw = fh.read(max_bytes)
        if start > 0:
            nl = raw.find(b"\n")
            if nl != -1 and nl < len(raw) - 1:
                raw = raw[nl + 1 :]
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _read_head_bytes(path: Path, max_bytes: int = 32768) -> str:
    try:
        if not path.is_file():
            return ""
        with path.open("rb") as fh:
            return fh.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return ""


def _extract_text_from_row(row: dict[str, Any]) -> str:
    for key in ("content", "text", "message", "summary", "response"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if isinstance(val, list):
            parts = []
            for item in val:
                if isinstance(item, str):
                    parts.append(item)
                elif isinstance(item, dict) and isinstance(item.get("text"), str):
                    parts.append(item["text"])
            joined = " ".join(p.strip() for p in parts if p.strip())
            if joined:
                return joined
    return ""


def read_latest_ctx_tokens(transcript_path: Path) -> int | None:
    tail = _read_tail_bytes(transcript_path, 65536)
    if not tail:
        return None
    for line in reversed(tail.splitlines()):
        line = line.strip()
        if not line or "PLANNER_RESPONSE" not in line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if not isinstance(row, dict) or row.get("type") != "PLANNER_RESPONSE":
            continue
        in_tok = row.get("input_tokens")
        cache_tok = row.get("cache_read_tokens")
        if in_tok is not None or cache_tok is not None:
            try:
                return int(in_tok or 0) + int(cache_tok or 0)
            except (TypeError, ValueError, OverflowError):
                continue
    return None


def _strip_ide_host_wrappers(txt: str) -> str:
    """Strip IDE-Host XML wrappers (<USER_REQUEST>, <ADDITIONAL_METADATA>, <SYSTEM_MESSAGE>)."""
    if not txt:
        return ""
    out = txt.strip()
    m = re.search(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", out, re.DOTALL)
    if m:
        out = m.group(1).strip()
    else:
        out = re.sub(r"<ADDITIONAL_METADATA>[\s\S]*?</ADDITIONAL_METADATA>", "", out)
        out = re.sub(r"<ADDITIONAL_METADATA>[\s\S]*$", "", out)
        out = re.sub(r"<SYSTEM_MESSAGE>[\s\S]*?</SYSTEM_MESSAGE>", "", out)
        out = re.sub(r"</?USER_REQUEST>", "", out)
        out = out.strip()
    return out


def read_latest_user_prompt(transcript_path: Path) -> str:
    """Return the latest explicit USER_INPUT text (stripped of IDE-Host XML wrappers)."""
    for max_bytes in (98304, 262144, 1_048_576):
        tail = _read_tail_bytes(transcript_path, max_bytes)
        if not tail:
            return ""
        for line in reversed(tail.splitlines()):
            if '"USER_INPUT"' not in line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if not isinstance(obj, dict) or obj.get("type") != "USER_INPUT":
                continue
            src = str(obj.get("source") or "")
            if src and src != "USER_EXPLICIT":
                continue
            txt = _strip_ide_host_wrappers(_extract_text_from_row(obj))
            if txt:
                return txt
    return ""


def has_active_swarm_workers(cid: str, brain_dir: Path = DEFAULT_BRAIN_DIR) -> bool:
    """Return True if brain/<cid>/.system_generated/swarm/members.json (or legacy swarm/members.json) has any non-killed worker."""
    candidates: list[Path] = []
    for parts in ((".system_generated", "swarm", "members.json"), ("swarm", "members.json")):
        try:
            candidates.append(_resolve_brain_path(brain_dir, cid, *parts))
        except ValueError:
            return False
    for members_file in candidates:
        if not members_file.is_file():
            continue
        try:
            data = json.loads(members_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return True  # fail-closed on corrupt/mid-write swarm manifest

        members: list[dict[str, Any]] = []
        if isinstance(data, list):
            members = [m for m in data if isinstance(m, dict)]
        elif isinstance(data, dict):
            raw_members = data.get("members")
            if isinstance(raw_members, list):
                members = [m for m in raw_members if isinstance(m, dict)]
            elif isinstance(raw_members, dict):
                members = [m for m in raw_members.values() if isinstance(m, dict)]
            else:
                members = [v for v in data.values() if isinstance(v, dict)]

        for m in members:
            if m.get("killed") is True:
                continue
            state = str(m.get("state") or "").strip().lower()
            if state in _TERMINAL_SWARM_STATES:
                continue
            return True
    return False


_ASK_QUESTION_TOOLS = frozenset({"ask_question", "AskUserQuestion"})


def _planner_row_calls_ask_question(row: dict[str, Any]) -> bool:
    """Return True only when PLANNER_RESPONSE invokes ask_question/AskUserQuestion as a structured tool call."""
    for field in ("tool_calls", "toolCalls", "function_calls", "functionCalls", "tool_uses"):
        calls = row.get(field)
        if not isinstance(calls, list):
            continue
        for item in calls:
            if not isinstance(item, dict):
                continue
            fn = item.get("function")
            name = (
                item.get("name")
                or item.get("toolName")
                or (fn.get("name") if isinstance(fn, dict) else "")
                or ""
            )
            if str(name).strip() in _ASK_QUESTION_TOOLS:
                return True
    content = row.get("content")
    if isinstance(content, list):
        for blk in content:
            if not isinstance(blk, dict):
                continue
            btype = str(blk.get("type") or "").strip().lower()
            if btype in ("tool_use", "function_call", "tool_call"):
                if str(blk.get("name") or "").strip() in _ASK_QUESTION_TOOLS:
                    return True
    return False


def has_unanswered_ask_question(transcript_path: Path) -> bool:
    """Return True if last PLANNER_RESPONSE in tail (<=64KB) has unanswered ask_question/AskUserQuestion."""
    tail = _read_tail_bytes(transcript_path, 65536)
    if not tail:
        return False
    for line in reversed(tail.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if not isinstance(row, dict):
            continue
        rtype = str(row.get("type") or "")
        if rtype == "USER_INPUT":
            # User already replied after any earlier planner response
            return False
        if rtype == "PLANNER_RESPONSE":
            return _planner_row_calls_ask_question(row)
    return False


_HOST_ENV_LS_ADDR = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
_HOST_ENV_CSRF = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()


def _ls_env() -> tuple[str, str] | None:
    addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if addr and csrf:
        return addr, csrf
    return None


def _normalize_loopback_ls_addr(raw_addr: str) -> str | None:
    """Normalize loopback LS address (supports optional http://, localhost, 127.0.0.1, [::1], ::1)."""
    addr = str(raw_addr or "").strip()
    if addr.lower().startswith("http://"):
        addr = addr[7:]
    if not addr or "://" in addr or "/" in addr or "@" in addr or "\\" in addr:
        return None
    if addr.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:([0-9]+)$", addr)
        if not m:
            return None
        host, port_s = m.group(1).lower(), m.group(2)
        if host != "::1" or not (port_s.isascii() and port_s.isdigit()):
            return None
        port = int(port_s)
        return f"[::1]:{port}" if 1 <= port <= 65535 else None
    if ":" not in addr:
        return None
    host, port_s = addr.rsplit(":", 1)
    if not (port_s.isascii() and port_s.isdigit()):
        return None
    port = int(port_s)
    if not (1 <= port <= 65535):
        return None
    host_low = host.lower()
    if host_low in ("localhost", "127.0.0.1"):
        return f"127.0.0.1:{port}"
    if host_low == "::1":
        return f"[::1]:{port}"
    return None


def _ls_post(method: str, body: dict[str, Any], timeout_s: int = LS_TIMEOUT_S) -> tuple[bool, dict[str, Any], str | None]:
    env = _ls_env()
    if not env:
        return False, {}, "ls_env_missing"
    addr, csrf = env
    norm_addr = _normalize_loopback_ls_addr(addr)
    if not norm_addr:
        return False, {}, "ls_non_loopback_refused"
    if os.environ.get("PYTEST_CURRENT_TEST"):
        host_norm = _normalize_loopback_ls_addr(_HOST_ENV_LS_ADDR) if _HOST_ENV_LS_ADDR else None
        if (_HOST_ENV_CSRF and csrf == _HOST_ENV_CSRF) or (
            _HOST_ENV_LS_ADDR and (addr == _HOST_ENV_LS_ADDR or (host_norm and norm_addr == host_norm))
        ):
            return False, {}, "ls_live_host_blocked_under_pytest"
    url = f"http://{norm_addr}/product.v1.ConversationService/{method}"
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url=url,
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-ide_host-csrf-token": csrf,
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            text = resp.read().decode("utf-8", errors="replace")
        if status != 200:
            return False, {}, f"ls_http_{status}"
        data = json.loads(text) if text.strip() else {}
        return True, (data if isinstance(data, dict) else {}), None
    except urllib.error.HTTPError as exc:
        return False, {}, f"ls_http_{exc.code}"
    except (TimeoutError, socket.timeout):
        return False, {}, "ls_timeout"
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        return False, {}, redact_secrets(f"ls_error:{type(exc).__name__}", [csrf])


def get_ls_conversation(cid: str, timeout_s: int = LS_TIMEOUT_S) -> dict[str, Any] | None:
    ok, data, _ = _ls_post("GetConversation", {"conversationId": cid}, timeout_s=timeout_s)
    if not ok:
        return None
    conv = data.get("conversation")
    return conv if isinstance(conv, dict) else data


def check_ls_conversation_guard(conv_obj: dict[str, Any] | None) -> tuple[bool, str]:
    """Return (should_skip, reason) for ConversationService/GetConversation response."""
    if not isinstance(conv_obj, dict) or not conv_obj:
        return False, ""
    ann = conv_obj.get("annotations") if isinstance(conv_obj.get("annotations"), dict) else {}
    if ann.get("archived") is True:
        return True, "ls_archived"
    if ann.get("pinned") is True:
        return True, "ls_pinned"
    if ann.get("starred") is True:
        return True, "ls_starred"
    st = conv_obj.get("state") if isinstance(conv_obj.get("state"), dict) else {}
    run_state = str(st.get("runState") or "").strip()
    if run_state and run_state != "RUN_STATE_IDLE":
        return True, f"ls_run_state:{run_state}"
    return False, ""


def _read_studio_token(token_file: Path) -> str | None:
    try:
        if not token_file.is_file():
            return None
        tok = token_file.read_text(encoding="utf-8", errors="replace").strip()
        return tok if tok else None
    except OSError:
        return None


def _is_substantial_title_candidate(txt: str) -> bool:
    clean = re.sub(r"<[^>]+>", " ", txt or "")
    clean = re.sub(r"\s+", " ", clean).strip()
    if len(clean) < 12:
        return False
    low = clean.lower().strip(" .!?,:;")
    if low in _TRIVIAL_PINGS:
        return False
    if low.startswith("continuing from compacted conversation"):
        return False
    return True


def build_sanitized_digest(
    transcript_path: Path,
    max_bytes: int = DEFAULT_DIGEST_MAX_BYTES,
    extra_secrets: list[str] | None = None,
) -> tuple[str, str]:
    """Build a <=14KB secret-redacted digest and short title hint from transcript.jsonl."""
    head = _read_head_bytes(transcript_path, 32768)

    try:
        file_size = transcript_path.stat().st_size if transcript_path.is_file() else 0
    except OSError:
        file_size = 0

    first_user = ""
    recent_turns: list[str] = []
    recent_user_texts: list[str] = []
    paths_seen: list[str] = []

    def _collect_paths(txt: str) -> None:
        for m in _FILE_PATH_RE.findall(txt):
            cleaned = m.rstrip(".,;:)]}")
            if cleaned and cleaned not in paths_seen:
                paths_seen.append(cleaned)
                if len(paths_seen) >= 20:
                    return

    for line in head.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except Exception:
            continue
        if not isinstance(row, dict):
            continue
        if row.get("type") == "USER_INPUT":
            txt = _strip_ide_host_wrappers(_extract_text_from_row(row))
            if txt:
                first_user = redact_secrets(txt, extra_secrets)[:600]
                break

    # Adaptive tail window (256KB -> 512KB -> 1MB) so heavy tool-output transcripts still yield >=10 real turns
    for tail_bytes in (262_144, 524_288, 1_048_576):
        tail = _read_tail_bytes(transcript_path, tail_bytes)
        if not tail:
            break
        parsed_turns: list[tuple[str, str]] = []
        parsed_users: list[str] = []
        for line in tail.splitlines():
            line = line.strip()
            if not line:
                continue
            if '"USER_INPUT"' not in line and '"PLANNER_RESPONSE"' not in line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                continue
            if not isinstance(row, dict):
                continue
            rtype = str(row.get("type") or "")
            if rtype not in ("USER_INPUT", "PLANNER_RESPONSE"):
                continue
            raw_txt = _extract_text_from_row(row)
            txt = _strip_ide_host_wrappers(raw_txt) if rtype == "USER_INPUT" else raw_txt.strip()
            if not txt:
                continue
            parsed_turns.append((rtype, txt))
            if rtype == "USER_INPUT":
                parsed_users.append(txt)
        recent_turns = []
        recent_user_texts = parsed_users
        # Collect paths from most recent turns first so active files win over stale ones
        for rtype, txt in reversed(parsed_turns[-16:]):
            _collect_paths(txt)
        for rtype, txt in parsed_turns[-12:]:
            limit = 800 if rtype == "USER_INPUT" else 1400
            clean_txt = redact_secrets(txt, extra_secrets)
            recent_turns.append(f"[{rtype}] {clean_txt[:limit]}")
        if len(parsed_turns) >= 10 or file_size <= tail_bytes:
            break

    if first_user:
        _collect_paths(first_user)

    # Prefer latest substantial user prompt as topic title; fall back to first_user
    title_raw = ""
    for candidate in reversed(recent_user_texts):
        if _is_substantial_title_candidate(candidate):
            title_raw = candidate
            break
    if not title_raw:
        title_raw = first_user or (recent_turns[0] if recent_turns else "Continued session")
    title_raw = re.sub(r"<[^>]+>", " ", title_raw)
    title_raw = re.sub(r"\s+", " ", title_raw).strip()
    title_redacted = redact_secrets(title_raw, extra_secrets)
    title_hint = title_redacted[:72].strip() or "Continued session"

    sections: list[str] = []
    if first_user:
        sections.append(f"### Initial User Goal\n{first_user}")
    if paths_seen:
        sections.append("### Referenced Paths\n" + "\n".join(f"- {p}" for p in paths_seen[:15]))
    if recent_turns:
        sections.append("### Recent Turns\n" + "\n\n".join(recent_turns))

    combined = "\n\n".join(sections) if sections else "(empty transcript digest)"
    sanitized = redact_secrets(combined, extra_secrets)
    bounded = _truncate_utf8(sanitized, max_bytes)
    return bounded, title_hint


def build_extractive_capsule(
    cid: str,
    digest_text: str,
    title_hint: str,
    ctx_tokens: int,
    fallback_reason: str | None = None,
) -> str:
    """Deterministic zero-LLM extractive handoff capsule."""
    reason_note = f" (extractive-fallback: {fallback_reason})" if fallback_reason else " (extractive-fallback)"
    body = _truncate_utf8(digest_text, 6000)
    return (
        f"# Shadow Handoff Capsule{reason_note}\n\n"
        f"- **Source conversation**: `conversation://{cid}`\n"
        f"- **Previous context**: ~{round(ctx_tokens / 1000.0)}k tokens\n"
        f"- **Topic**: {title_hint}\n"
        f"- **Interactive cards**: Preserve owner rule #13059 (`ask_question` with one `(Recommended)` option for decisions).\n\n"
        f"## Extracted Context Digest\n\n"
        f"{body}\n"
    )


def _is_valid_capsule_markdown(text: str, verdict: Any = None) -> tuple[bool, str]:
    """Validate that Neon output is an actual handoff capsule and NOT a QA code-review critique."""
    s = (text or "").strip()
    if len(s) < 120:
        return False, "too_short"
    if isinstance(verdict, str) and verdict.strip().upper() == "FAIL":
        return False, "qa_verdict_fail"
    low = s.lower()
    for marker in _QA_CRITIQUE_MARKERS:
        if marker in low:
            return False, "qa_critique_detected"
    sections_found = len(_CAPSULE_SECTION_RE.findall(s))
    if sections_found < 2:
        return False, "missing_sections"
    return True, "ok"


def call_neon_capsule(
    *,
    cid: str,
    digest_text: str,
    title_hint: str,
    ctx_tokens: int,
    neon_url: str = DEFAULT_NEON_URL,
    token_file: Path = DEFAULT_TOKEN_FILE,
    timeout_s: int = NEON_TIMEOUT_S,
) -> tuple[str | None, str, str | None]:
    """Call Control Studio `4 Neon` POST /api/qa/review in synthesis mode to build a handoff capsule.

    Returns (capsule_markdown_or_None, source_label, fallback_reason_or_None).
    Never logs or returns the raw studio API token.
    """
    token = _read_studio_token(token_file)
    if not token:
        return None, "extractive-fallback", "token_missing"

    clean_digest = _truncate_utf8(redact_secrets(digest_text, [token]), DEFAULT_DIGEST_MAX_BYTES)
    # Keep total prompt under 15,500 chars so studio_worker.py Task[:16000] never truncates it
    max_digest_chars = max(2000, 15_500 - len(CAPSULE_SYNTHESIS_HEADER))
    if len(clean_digest) > max_digest_chars:
        clean_digest = clean_digest[:max_digest_chars] + "\n...[TRUNCATED]..."
    synthesis_prompt = CAPSULE_SYNTHESIS_HEADER + clean_digest

    req_body = {
        "task_id": f"shadow-capsule-{_safe_cid(cid)[:12]}-{uuid.uuid4().hex[:6]}",
        "model": NEON_MODEL,
        "reasoning": NEON_REASONING,
        "mode": "oneshot",
        "max_tool_steps": 0,
        "timeout_s": int(timeout_s),
        "rubric": CAPSULE_RUBRIC,
        "prompt": synthesis_prompt,
        "evidence": redact_secrets(
            f"conversation_id={cid} context_size={ctx_tokens} title_hint={title_hint}",
            [token],
        ),
        "cleanup_tab": True,
    }
    parsed_neon = urllib.parse.urlsplit(str(neon_url or "").strip())
    if parsed_neon.scheme.lower() != "http" or not parsed_neon.netloc or "@" in parsed_neon.netloc:
        return None, "extractive-fallback", "invalid_neon_url"
    norm_host = _normalize_loopback_ls_addr(parsed_neon.netloc)
    if not norm_host:
        return None, "extractive-fallback", "non_loopback_neon_url"
    safe_neon_url = urllib.parse.urlunsplit(
        ("http", norm_host, parsed_neon.path or "/api/qa/review", parsed_neon.query, "")
    )
    raw = json.dumps(req_body, ensure_ascii=False).encode("utf-8")
    try:
        req = urllib.request.Request(
            url=safe_neon_url,
            data=raw,
            method="POST",
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
                "X-Neon-Studio-Token": token,
                "X-NS-Caller": "shadow-compactor",
            },
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout_s) as resp:
            status = getattr(resp, "status", 200)
            body_text = resp.read().decode("utf-8", errors="replace")
    except ValueError:
        return None, "extractive-fallback", "invalid_neon_url"
    except urllib.error.HTTPError as exc:
        return None, "extractive-fallback", f"http_{exc.code}"
    except (TimeoutError, socket.timeout):
        return None, "extractive-fallback", "timeout"
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return None, "extractive-fallback", "timeout"
        return None, "extractive-fallback", "server_unreachable"
    except http.client.HTTPException:
        return None, "extractive-fallback", "http_protocol_error"
    except OSError:
        return None, "extractive-fallback", "server_unreachable"

    if status != 200:
        return None, "extractive-fallback", f"http_{status}"

    try:
        data = json.loads(body_text)
    except json.JSONDecodeError:
        return None, "extractive-fallback", "invalid_json"

    if not isinstance(data, dict):
        return None, "extractive-fallback", "invalid_shape"
    if data.get("fallback_recommended") is True or data.get("ok") is False:
        reason = str(data.get("fallback_reason") or data.get("reason") or "neon_unavailable")
        return None, "extractive-fallback", redact_secrets(reason, [token])

    capsule_raw = ""
    for key in ("capsule_markdown", "summary", "review", "text", "raw_text"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            capsule_raw = val.strip()
            break

    if not capsule_raw:
        return None, "extractive-fallback", "empty_neon_response"

    capsule_md = redact_secrets(capsule_raw, [token])
    ok_capsule, invalid_reason = _is_valid_capsule_markdown(capsule_md, verdict=data.get("verdict"))
    if not ok_capsule:
        return None, "extractive-fallback", f"invalid_capsule:{invalid_reason}"

    return capsule_md, "neon-4-neon", None


def build_and_save_capsule(
    *,
    cid: str,
    transcript_path: Path,
    ctx_tokens: int,
    idle_sec: float,
    state_dir: Path = DEFAULT_STATE_DIR,
    neon_url: str = DEFAULT_NEON_URL,
    token_file: Path = DEFAULT_TOKEN_FILE,
    timeout_s: int = NEON_TIMEOUT_S,
    now: float | None = None,
) -> dict[str, Any]:
    ts = time.time() if now is None else float(now)
    studio_tok = _read_studio_token(token_file)
    csrf_tok = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    arbiter_tok = _load_agy_rotate_helper()._resolve_arbiter_token()
    extra_secrets = [s for s in (studio_tok, csrf_tok, arbiter_tok) if s]

    digest_text, title_hint = build_sanitized_digest(
        transcript_path,
        max_bytes=DEFAULT_DIGEST_MAX_BYTES,
        extra_secrets=extra_secrets,
    )

    capsule_md, source, fallback_reason = call_neon_capsule(
        cid=cid,
        digest_text=digest_text,
        title_hint=title_hint,
        ctx_tokens=ctx_tokens,
        neon_url=neon_url,
        token_file=token_file,
        timeout_s=timeout_s,
    )
    if not capsule_md:
        capsule_md = build_extractive_capsule(
            cid=cid,
            digest_text=digest_text,
            title_hint=title_hint,
            ctx_tokens=ctx_tokens,
            fallback_reason=fallback_reason,
        )
        source = "extractive-fallback"

    capsule_md = redact_secrets(capsule_md, extra_secrets)
    digest_bytes_raw = digest_text.encode("utf-8", errors="replace")
    capsule_bytes_raw = capsule_md.encode("utf-8", errors="replace")
    record: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "conversation_id": cid,
        "built_ts": math.floor(ts * 100.0) / 100.0,
        "built_at": _utc_iso(ts),
        "ctx_tokens": int(ctx_tokens),
        "idle_sec": round(float(idle_sec), 1),
        "source": source,
        "title_hint": title_hint,
        "capsule_markdown": capsule_md,
        "digest_bytes": len(digest_bytes_raw),
        "digest_sha256": hashlib.sha256(digest_bytes_raw).hexdigest(),
        "capsule_sha256": hashlib.sha256(capsule_bytes_raw).hexdigest(),
        "taint_policy": "host_verified_capsule_v1",
        "fallback_reason": fallback_reason,
    }
    hkey = _capsule_hmac_key(state_dir, create=True)
    if hkey is None:
        raise RuntimeError("capsule_hmac_key_unavailable")
    record["envelope_hmac"] = _compute_capsule_envelope_mac(record, hkey)
    _atomic_write_json(capsule_path(state_dir, cid), record)
    return record


def verify_capsule_provenance(
    record: dict[str, Any] | None,
    *,
    expected_cid: str | None = None,
    hmac_key: bytes | None = None,
) -> bool:
    """Fail-closed verification of host-attached capsule provenance, metadata binding & HMAC."""
    if not isinstance(record, dict):
        return False
    if record.get("taint_policy") != "host_verified_capsule_v1":
        return False
    if expected_cid is not None and record.get("conversation_id") != expected_cid:
        return False
    expected = record.get("capsule_sha256")
    md = record.get("capsule_markdown")
    if not isinstance(expected, str) or len(expected) != 64 or not isinstance(md, str) or not md.strip():
        return False
    actual = hashlib.sha256(md.encode("utf-8", errors="replace")).hexdigest()
    if not hmac.compare_digest(actual, expected):
        return False
    if hmac_key is not None:
        mac = record.get("envelope_hmac")
        if not isinstance(mac, str) or len(mac) != 64:
            return False
        expected_mac = _compute_capsule_envelope_mac(record, hmac_key)
        if not hmac.compare_digest(expected_mac, mac):
            return False
    return True


def _is_capsule_fresh(existing: dict[str, Any] | None, ctx_tokens: int, now: float) -> bool:
    if not isinstance(existing, dict):
        return False
    try:
        prev_ctx = int(existing.get("ctx_tokens") or 0)
        cur_ctx = int(ctx_tokens)
        prev_ts = float(existing.get("built_ts") or 0.0)
        now_f = float(now)
    except (TypeError, ValueError, OverflowError):
        return False
    if prev_ts <= 0.0 or prev_ctx <= 0:
        return False
    if not (math.isfinite(prev_ts) and math.isfinite(now_f)):
        return False
    age = now_f - prev_ts
    if age < 0.0 or age >= IDEMPOTENT_TTL_SEC:
        return False
    return abs(cur_ctx - prev_ctx) < IDEMPOTENT_CTX_DELTA


def scan_conversations(
    *,
    state_dir: Path = DEFAULT_STATE_DIR,
    brain_dir: Path = DEFAULT_BRAIN_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    neon_url: str = DEFAULT_NEON_URL,
    token_file: Path = DEFAULT_TOKEN_FILE,
    min_ctx: int = DEFAULT_MIN_CTX,
    min_idle: int = DEFAULT_MIN_IDLE,
    max_idle: int = DEFAULT_MAX_IDLE,
    active_min_ctx: int = DEFAULT_ACTIVE_MIN_CTX,
    active_min_idle: int = DEFAULT_ACTIVE_MIN_IDLE,
    timeout_s: int = NEON_TIMEOUT_S,
    dry_run: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Zero-LLM sensor + lazy capsule pre-builder. NEVER calls CreateConversation."""
    ts = time.time() if now is None else float(now)
    summary: dict[str, Any] = {
        "ok": True,
        "ts": round(ts, 2),
        "utc": _utc_iso(ts),
        "dry_run": bool(dry_run),
        "disabled": False,
        "scanned": 0,
        "eligible": 0,
        "built": 0,
        "skipped": 0,
        "errors": 0,
        "items": [],
    }

    if is_disabled(state_dir):
        summary["disabled"] = True
        return summary

    if not state_dir.is_dir():
        if not dry_run:
            _atomic_write_json(artifacts_dir / "pulse.json", {k: v for k, v in summary.items() if k != "items"})
        return summary

    for entry in sorted(state_dir.glob("*.json")):
        if entry.name.startswith("."):
            continue
        cid = entry.stem
        summary["scanned"] += 1
        try:
            state = json.loads(entry.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                summary["skipped"] += 1
                continue
        except Exception:
            summary["errors"] += 1
            continue

        if state.get("is_swarm_worker") is True:
            summary["skipped"] += 1
            continue

        try:
            updated_ts = float(state.get("updated_ts") or 0.0)
            if not math.isfinite(updated_ts):
                raise ValueError("non_finite_updated_ts")
        except (TypeError, ValueError, OverflowError):
            summary["errors"] += 1
            continue
        if updated_ts <= 0:
            summary["skipped"] += 1
            continue
        idle_sec = ts - updated_ts
        if idle_sec > max_idle:
            summary["skipped"] += 1
            continue

        try:
            transcript_path = _resolve_brain_path(brain_dir, cid, ".system_generated", "logs", "transcript.jsonl")
        except ValueError:
            summary["skipped"] += 1
            summary["items"].append({"cid": _safe_cid(cid), "action": "skip", "reason": "invalid_cid"})
            continue
        ctx_tokens = read_latest_ctx_tokens(transcript_path)
        if ctx_tokens is None:
            try:
                ctx_tokens = int(state.get("peak_ctx_tokens") or 0)
            except (TypeError, ValueError, OverflowError):
                summary["errors"] += 1
                continue
        if state.get("rotated_to_cid"):
            try:
                rot_ctx = int(state.get("rotated_from_ctx") or 0)
                rot_at = float(state.get("rotated_at") or 0.0)
                if not math.isfinite(rot_at):
                    raise ValueError("non_finite_rot_at")
            except (TypeError, ValueError, OverflowError):
                summary["errors"] += 1
                continue
            if (rot_at > 0 and updated_ts <= rot_at) or (rot_ctx > 0 and ctx_tokens <= rot_ctx + IDEMPOTENT_CTX_DELTA):
                summary["skipped"] += 1
                summary["items"].append({"cid": cid, "action": "skip", "reason": "already_rotated"})
                continue
        idle_eligible = (ctx_tokens >= min_ctx) and (idle_sec >= min_idle)
        active_eligible = (ctx_tokens >= active_min_ctx) and (idle_sec >= active_min_idle)
        if not (idle_eligible or active_eligible):
            summary["skipped"] += 1
            continue

        # Safety guard 1: active swarm workers
        if has_active_swarm_workers(cid, brain_dir):
            summary["skipped"] += 1
            summary["items"].append({"cid": cid, "action": "skip", "reason": "active_swarm"})
            continue

        # Safety guard 2: unanswered ask_question in transcript tail
        if has_unanswered_ask_question(transcript_path):
            summary["skipped"] += 1
            summary["items"].append({"cid": cid, "action": "skip", "reason": "unanswered_ask_question"})
            continue

        # Safety guard 3: LS ConversationService state (when env available)
        if _ls_env() is not None:
            conv_obj = get_ls_conversation(cid)
            ls_skip, ls_reason = check_ls_conversation_guard(conv_obj)
            if ls_skip:
                summary["skipped"] += 1
                summary["items"].append({"cid": cid, "action": "skip", "reason": ls_reason})
                continue

        # Idempotency check
        existing = load_capsule(state_dir, cid)
        if _is_capsule_fresh(existing, ctx_tokens, ts):
            summary["skipped"] += 1
            summary["items"].append({"cid": cid, "action": "skip", "reason": "capsule_fresh"})
            continue

        summary["eligible"] += 1
        if dry_run:
            summary["items"].append({
                "cid": cid,
                "action": "would_build",
                "ctx_tokens": ctx_tokens,
                "idle_sec": round(idle_sec, 1),
            })
            continue

        try:
            cap = build_and_save_capsule(
                cid=cid,
                transcript_path=transcript_path,
                ctx_tokens=ctx_tokens,
                idle_sec=idle_sec,
                state_dir=state_dir,
                neon_url=neon_url,
                token_file=token_file,
                timeout_s=timeout_s,
                now=ts,
            )
            summary["built"] += 1
            item_log = {
                "ts": round(ts, 2),
                "utc": _utc_iso(ts),
                "event": "capsule_built",
                "cid": cid,
                "ctx_tokens": ctx_tokens,
                "idle_sec": round(idle_sec, 1),
                "source": cap["source"],
                "fallback_reason": cap.get("fallback_reason"),
                "digest_bytes": cap.get("digest_bytes"),
            }
            _append_jsonl(artifacts_dir / "shadow_compactor.jsonl", item_log)
            summary["items"].append({"cid": cid, "action": "built", "source": cap["source"]})
        except Exception as exc:
            summary["errors"] += 1
            summary["items"].append({"cid": cid, "action": "error", "error": type(exc).__name__})

    if not dry_run:
        pulse = {k: v for k, v in summary.items() if k != "items"}
        _atomic_write_json(artifacts_dir / "pulse.json", pulse)

    return summary


def rotate_conversation(
    cid: str,
    *,
    user_prompt: str = "",
    use_latest_user_prompt: bool = False,
    model: str = "",
    archive_old: bool = False,
    dry_run: bool = False,
    force: bool = False,
    now: float | None = None,
    state_dir: Path = DEFAULT_STATE_DIR,
    brain_dir: Path = DEFAULT_BRAIN_DIR,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    transcript_path: Path | None = None,
    neon_url: str = DEFAULT_NEON_URL,
    token_file: Path = DEFAULT_TOKEN_FILE,
    timeout_s: int = NEON_TIMEOUT_S,
) -> dict[str, Any]:
    """Load or build capsule and create a fresh `[cont]` conversation via ConversationService."""
    clean_cid = _validate_cid(cid)
    ts = time.time() if now is None else float(now)
    csrf_tok = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    arbiter_tok = _load_agy_rotate_helper()._resolve_arbiter_token()
    studio_tok = _read_studio_token(token_file)
    extra_secrets = [s for s in (csrf_tok, arbiter_tok, studio_tok) if s]

    kwargs: dict[str, Any] = {
        "user_prompt": user_prompt,
        "use_latest_user_prompt": use_latest_user_prompt,
        "model": model,
        "archive_old": archive_old,
        "dry_run": dry_run,
        "force": force,
        "ts": ts,
        "state_dir": state_dir,
        "brain_dir": brain_dir,
        "artifacts_dir": artifacts_dir,
        "transcript_path": transcript_path,
        "neon_url": neon_url,
        "token_file": token_file,
        "timeout_s": timeout_s,
        "csrf_tok": csrf_tok,
        "extra_secrets": extra_secrets,
    }
    if dry_run:
        return _rotate_conversation_unlocked(clean_cid, **kwargs)
    try:
        with _rotation_lock(state_dir, clean_cid):
            return _rotate_conversation_unlocked(clean_cid, **kwargs)
    except TimeoutError as exc:
        return _scrub_obj(
            {
                "ok": False,
                "new_cid": None,
                "old_cid": clean_cid,
                "capsule_path": str(capsule_path(state_dir, clean_cid)),
                "source": "lock-timeout",
                "saved_est_fresh_in": 0,
                "archived_old": False,
                "error": str(exc),
            },
            extra_secrets,
        )


def _rotate_conversation_unlocked(
    clean_cid: str,
    *,
    user_prompt: str,
    use_latest_user_prompt: bool,
    model: str,
    archive_old: bool,
    dry_run: bool,
    force: bool,
    ts: float,
    state_dir: Path,
    brain_dir: Path,
    artifacts_dir: Path,
    transcript_path: Path | None,
    neon_url: str,
    token_file: Path,
    timeout_s: int,
    csrf_tok: str,
    extra_secrets: list[str],
) -> dict[str, Any]:
    tpath = transcript_path or _resolve_brain_path(
        brain_dir, clean_cid, ".system_generated", "logs", "transcript.jsonl"
    )
    st_data: dict[str, Any] = {}
    st_path = state_dir / f"{_safe_cid(clean_cid)}.json"
    if st_path.is_file():
        try:
            parsed_st = json.loads(st_path.read_text(encoding="utf-8"))
            if isinstance(parsed_st, dict):
                st_data = parsed_st
        except Exception:
            st_data = {}

    ctx_tokens = read_latest_ctx_tokens(tpath)
    if ctx_tokens is None:
        try:
            ctx_tokens = int(st_data.get("peak_ctx_tokens") or 0)
        except (TypeError, ValueError, OverflowError):
            ctx_tokens = 0

    cap_path = capsule_path(state_dir, clean_cid)

    if use_latest_user_prompt and not user_prompt.strip():
        user_prompt = read_latest_user_prompt(tpath)

    # Idempotency guard: if already rotated at this context size, do not spawn a duplicate [cont] chat
    existing_new_cid = str(st_data.get("rotated_to_cid") or "").strip()
    try:
        rot_ctx = int(st_data.get("rotated_from_ctx") or 0)
    except (TypeError, ValueError):
        rot_ctx = 0
    if existing_new_cid and not force and rot_ctx > 0 and ctx_tokens <= rot_ctx + IDEMPOTENT_CTX_DELTA:
        cap_existing = load_capsule(state_dir, clean_cid)
        cap_md_existing = str((cap_existing or {}).get("capsule_markdown") or "")
        cap_est = max(500, len(cap_md_existing.encode("utf-8", errors="replace")) // 4) if cap_md_existing else 500
        saved_est_existing = max(0, int(ctx_tokens) - cap_est)
        if not dry_run and "pending_auto_rotate" in st_data:
            st_data.pop("pending_auto_rotate", None)
            try:
                _atomic_write_json(st_path, st_data)
            except Exception:
                pass
        return _scrub_obj(
            {
                "ok": True,
                "new_cid": existing_new_cid,
                "old_cid": clean_cid,
                "already_rotated": True,
                "dry_run": bool(dry_run),
                "capsule_path": str(cap_path),
                "source": str((cap_existing or {}).get("source") or "existing-rotation"),
                "saved_est_fresh_in": saved_est_existing,
                "archived_old": bool(st_data.get("archived_old", False)),
                "error": None,
            },
            extra_secrets,
        )

    cap = load_capsule(state_dir, clean_cid)
    tamper_rebuilt = cap is None and cap_path.is_file()
    if cap is None or force or not _is_capsule_fresh(cap, ctx_tokens, ts):
        if dry_run:
            digest_text, dry_title_hint = build_sanitized_digest(tpath, extra_secrets=extra_secrets)
            raw_dry_md = build_extractive_capsule(
                clean_cid, digest_text, dry_title_hint, ctx_tokens, fallback_reason="dry_run"
            )
            cap = {
                "schema": SCHEMA_VERSION,
                "conversation_id": clean_cid,
                "source": "extractive-dry-run",
                "title_hint": dry_title_hint or "Continued session",
                "capsule_markdown": redact_secrets(raw_dry_md, extra_secrets),
                "capsule_tamper_rebuilt": tamper_rebuilt,
            }
        else:
            cap = build_and_save_capsule(
                cid=clean_cid,
                transcript_path=tpath,
                ctx_tokens=ctx_tokens,
                idle_sec=0.0,
                state_dir=state_dir,
                neon_url=neon_url,
                token_file=token_file,
                timeout_s=timeout_s,
                now=ts,
            )
            if tamper_rebuilt:
                cap["capsule_tamper_rebuilt"] = True

    capsule_md = str(cap.get("capsule_markdown") or "")
    source = str(cap.get("source") or "extractive-fallback")
    title_hint = str(cap.get("title_hint") or "Continued session").strip() or "Continued session"
    cap_est_tokens = max(500, len(capsule_md.encode("utf-8", errors="replace")) // 4)
    saved_est = max(0, int(ctx_tokens) - cap_est_tokens)

    prompt_parts = [
        f"Continuing from compacted conversation `conversation://{clean_cid}`.",
        "Preserve interactive decision cards (`ask_question` with one `(Recommended)` option, owner #13059).",
        "",
        capsule_md,
    ]
    if user_prompt.strip():
        prompt_parts.extend(["", "## User Request", "", redact_secrets(user_prompt.strip(), extra_secrets)])
    combined_prompt = "\n".join(prompt_parts)

    create_body: dict[str, Any] = {
        "title": f"[cont] {title_hint[:72]}",
        "tags": ["shadow-compacted"],
        "prompt": [{"text": combined_prompt}],
    }
    explicit_model = model.strip()
    m_ok, pinned_model, m_err, _mres = _resolve_compactor_model(
        explicit_model,
        tpath=tpath,
        brain_dir=brain_dir,
        st_data=st_data,
    )
    if not m_ok:
        return _scrub_obj(
            {
                "ok": False,
                "new_cid": None,
                "old_cid": clean_cid,
                "dry_run": bool(dry_run),
                "capsule_path": str(cap_path),
                "source": source,
                "saved_est_fresh_in": saved_est,
                "archived_old": False,
                "error": m_err,
            },
            extra_secrets,
        )
    create_body["model"] = pinned_model
    proj_id = os.environ.get("ANTIGRAVITY_PROJECT_ID", "").strip()
    if proj_id:
        create_body["projectId"] = proj_id

    has_ls_addr = bool(os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip())
    has_ls_csrf = bool(csrf_tok)
    ls_ready = has_ls_addr and has_ls_csrf

    if dry_run:
        return _scrub_obj(
            {
                "ok": ls_ready,
                "dry_run": True,
                "new_cid": None,
                "old_cid": clean_cid,
                "capsule_path": str(cap_path),
                "capsule_exists": cap_path.is_file(),
                "source": source,
                "saved_est_fresh_in": saved_est,
                "archived_old": False,
                "ls_env_ready": ls_ready,
                "has_ls_addr": has_ls_addr,
                "has_ls_csrf": has_ls_csrf,
                "has_project_id": bool(proj_id),
                "payload_summary": {
                    "title": create_body["title"],
                    "tags": create_body["tags"],
                    "model": create_body.get("model"),
                    "has_project_id": "projectId" in create_body,
                    "prompt_chars": len(combined_prompt),
                    "has_user_prompt": bool(user_prompt.strip()),
                },
                "error": None if ls_ready else "ls_env_missing",
            },
            extra_secrets,
        )

    if not ls_ready:
        return _scrub_obj(
            {
                "ok": False,
                "new_cid": None,
                "old_cid": clean_cid,
                "capsule_path": str(cap_path),
                "source": source,
                "saved_est_fresh_in": saved_est,
                "archived_old": False,
                "error": "ls_env_missing",
            },
            extra_secrets,
        )

    ok, data, err = _ls_post("CreateConversation", create_body, timeout_s=LS_TIMEOUT_S)
    if not ok:
        return _scrub_obj(
            {
                "ok": False,
                "new_cid": None,
                "old_cid": clean_cid,
                "capsule_path": str(cap_path),
                "source": source,
                "saved_est_fresh_in": saved_est,
                "archived_old": False,
                "error": err or "create_failed",
            },
            extra_secrets,
        )

    conv_obj = data.get("conversation") if isinstance(data.get("conversation"), dict) else data
    new_cid = str(conv_obj.get("id") or "").strip() if isinstance(conv_obj, dict) else ""
    if not new_cid:
        return _scrub_obj(
            {
                "ok": False,
                "new_cid": None,
                "old_cid": clean_cid,
                "capsule_path": str(cap_path),
                "source": source,
                "saved_est_fresh_in": saved_est,
                "archived_old": False,
                "error": "missing_new_cid",
            },
            extra_secrets,
        )

    archived_old = False
    if archive_old:
        a_ok, _, _ = _ls_post(
            "UpdateConversation",
            {"conversationId": clean_cid, "annotations": {"archived": True}},
            timeout_s=LS_TIMEOUT_S,
        )
        archived_old = bool(a_ok)

    # Mark old conversation's token-guard state cleanly so it never loops if revisited
    st_data["rotated_to_cid"] = new_cid
    st_data["rotated_at"] = round(ts, 2)
    st_data["rotated_from_ctx"] = int(ctx_tokens)
    st_data["archived_old"] = archived_old
    st_data.pop("pending_auto_rotate", None)
    state_persisted = True
    state_persist_error: str | None = None
    try:
        _atomic_write_json(st_path, st_data)
    except Exception as exc:
        state_persisted = False
        state_persist_error = f"state_persist_failed:{type(exc).__name__}"
        print(f"[shadow-compactor] {state_persist_error} for {clean_cid}", file=sys.stderr)

    result = {
        "ok": True,
        "new_cid": new_cid,
        "old_cid": clean_cid,
        "capsule_path": str(cap_path),
        "source": source,
        "saved_est_fresh_in": saved_est,
        "archived_old": archived_old,
        "state_persisted": state_persisted,
        "warning": state_persist_error,
        "error": None,
    }
    try:
        _append_jsonl(
            artifacts_dir / "shadow_compactor.jsonl",
            {
                "ts": round(ts, 2),
                "utc": _utc_iso(ts),
                "event": "rotated",
                "old_cid": clean_cid,
                "new_cid": new_cid,
                "capsule_path": str(cap_path),
                "source": source,
                "saved_est_fresh_in": saved_est,
                "archived_old": archived_old,
            },
        )
    except Exception:
        pass
    return _scrub_obj(result, extra_secrets)


def _write_stdout(obj: Any) -> None:
    if sys.stdout is not None:
        if hasattr(sys.stdout, "reconfigure"):
            try:
                sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
        sys.stdout.write(json.dumps(obj, ensure_ascii=True) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Workstation Pattern C Zero-Waste Shadow Compactor")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scan", action="store_true", help="Scan idle conversations and lazily pre-build capsules")
    mode.add_argument("--rotate", metavar="CID", help="Rotate conversation CID into a fresh [cont] chat")

    parser.add_argument("--dry-run", action="store_true", help="Do not call Control Studio, CreateConversation, or write files")
    parser.add_argument("--force", action="store_true", help="Force rotation even if already rotated")
    parser.add_argument("--min-ctx", type=int, default=DEFAULT_MIN_CTX)
    parser.add_argument("--min-idle", type=int, default=DEFAULT_MIN_IDLE)
    parser.add_argument("--max-idle", type=int, default=DEFAULT_MAX_IDLE)
    parser.add_argument("--active-min-ctx", type=int, default=DEFAULT_ACTIVE_MIN_CTX)
    parser.add_argument("--active-min-idle", type=int, default=DEFAULT_ACTIVE_MIN_IDLE)
    parser.add_argument("--user-prompt", default="", help="Optional user prompt to append on --rotate")
    parser.add_argument("--latest-user-prompt", action="store_true", help="Read latest explicit USER_INPUT from transcript on --rotate")
    parser.add_argument("--model", default="", help="Optional model ID/tier for rotated conversation")
    parser.add_argument("--archive-old", action="store_true", help="Archive old conversation after --rotate")
    parser.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR))
    parser.add_argument("--brain-dir", default=str(DEFAULT_BRAIN_DIR))
    parser.add_argument("--artifacts-dir", default=str(DEFAULT_ARTIFACTS_DIR))
    parser.add_argument("--neon-url", default=DEFAULT_NEON_URL)
    parser.add_argument("--token-file", default=str(DEFAULT_TOKEN_FILE))
    parser.add_argument("--timeout", type=int, default=NEON_TIMEOUT_S)
    args = parser.parse_args(argv)

    state_dir = Path(args.state_dir)
    brain_dir = Path(args.brain_dir)
    artifacts_dir = Path(args.artifacts_dir)
    token_file = Path(args.token_file)

    if args.scan:
        out = scan_conversations(
            state_dir=state_dir,
            brain_dir=brain_dir,
            artifacts_dir=artifacts_dir,
            neon_url=args.neon_url,
            token_file=token_file,
            min_ctx=args.min_ctx,
            min_idle=args.min_idle,
            max_idle=args.max_idle,
            active_min_ctx=args.active_min_ctx,
            active_min_idle=args.active_min_idle,
            timeout_s=args.timeout,
            dry_run=args.dry_run,
        )
        _write_stdout(out)
        return 0

    out = rotate_conversation(
        args.rotate,
        user_prompt=args.user_prompt,
        use_latest_user_prompt=args.latest_user_prompt,
        model=args.model,
        archive_old=args.archive_old,
        dry_run=args.dry_run,
        force=args.force,
        state_dir=state_dir,
        brain_dir=brain_dir,
        artifacts_dir=artifacts_dir,
        neon_url=args.neon_url,
        token_file=token_file,
        timeout_s=args.timeout,
    )
    _write_stdout(out)
    _uro_emit("shadow_compactor", "rotate", status="ok" if out.get("ok") else "err")
    return 0 if out.get("ok") else 1




def _uro_embed():
    import importlib.util as _iu, os as _os, pathlib as _pl, sys as _sy
    if "_uroboros_embed" in _sy.modules:
        return _sy.modules["_uroboros_embed"]
    _r = (_os.environ.get("INTEGRITY_ROOT") or "").strip()
    if _r:
        _f = _pl.Path(_r) / "operator-tools" / "uroboros-macros" / "uroboros_embed.py"
    else:
        _here = _pl.Path(__file__).resolve()
        _ws = _pl.Path(_os.environ.get("INTEGRITY_WORKSPACE", _os.getcwd()))
        _cand = (_here.parents[2] if len(_here.parents) > 2 else _ws) / "operator-tools" / "uroboros-macros" / "uroboros_embed.py"
        _f = _cand if _cand.is_file() else (_ws / "operator-tools" / "uroboros-macros" / "uroboros_embed.py")
    _k = str(_f)
    _miss = getattr(_uro_embed, "_miss", None)
    if _miss is None:
        _miss = set()
        _uro_embed._miss = _miss
    if _k in _miss:
        return None
    try:
        if not _f.is_file():
            _miss.add(_k)
            return None
        _s = _iu.spec_from_file_location("_uroboros_embed", _k)
        if _s is None or _s.loader is None:
            _miss.add(_k)
            return None
        _m = _iu.module_from_spec(_s)
        _sy.modules["_uroboros_embed"] = _m
        _s.loader.exec_module(_m)
        return _m
    except Exception:
        _sy.modules.pop("_uroboros_embed", None)
        _miss.add(_k)
        return None


def _uro_emit(mod: str, op: str, **kw) -> None:
    try:
        _u = _uro_embed()
        if _u is not None:
            _u.emit_event(mod, op, **kw)
    except Exception:
        pass


if __name__ == "__main__":
    raise SystemExit(main())
