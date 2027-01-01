#!/usr/bin/env python3
"""Strict 5-Wave Zero P0-P3 Convergence Ledger & Verifier v3 (Tamper-Evident, Atomic).

Hardened across Wave 1 & Wave 2 Blind Red-Team audits:
  1. Fail-closed `required_clean_streak >= REQUIRED_CLEAN_STREAK (5)`.
  2. Strict anchored `COUNTS: P0=<n> P1=<n> P2=<n> P3=<n>` parsing AFTER stripping fenced code
     blocks and `>` blockquotes, enforcing exact 1:1 `trailer_count == workers_count` binding
     and exact sum match against recorded `p0..p3`.
  3. Strict 64-hex SHA-256 format validation for `code_sha256` & `evidence_sha256`.
  4. Strict type enforcement: rejects `bool` counts, `bool`-coercible non-bool gate flags
     (e.g. `"false"`), negative/non-int counts, `workers_count < 1`, empty/whitespace or
     untrimmed-duplicate `wave_id`, and globally duplicate `evidence_sha256`.
  5. Cryptographic `prev_wave_sha256` + `wave_sha256` hash chain AND strict UTC ISO-8601
     monotonic `recorded_utc` verification AND `evidence_trailers_count == workers_count`.
  6. FD-bound OS advisory exclusive lock (`msvcrt.locking` on Windows, `fcntl.flock` on POSIX)
     with automatic kernel release on FD close/crash (no lockfile unlinking/renaming) + atomic
     temp-file with cleanup, Windows `PermissionError` backoff retry, and POSIX dir `fsync`.
  7. UTF-8-BOM (`utf-8-sig`) safe reads.
"""
from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path
from typing import Any, Callable

from markdown_it import MarkdownIt
from markdown_it.rules_inline import escape as _md_inline_escape
from markdown_it.rules_inline import newline as _md_inline_newline

REQUIRED_CLEAN_STREAK = 5
VALID_SEVERITIES = ("P0", "P1", "P2", "P3")
_SHA64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)


def _build_commonmark_parser() -> MarkdownIt:
    """Build CommonMark 0.31.2 parser that records exact source line offsets on every softbreak/hardbreak token."""
    md = MarkdownIt("commonmark")

    def _tracked_nl(state: Any, silent: bool) -> bool:
        pos0 = state.pos
        ok = _md_inline_newline(state, silent)
        if ok and not silent and state.tokens and state.tokens[-1].type in ("softbreak", "hardbreak"):
            state.tokens[-1].meta["next_line_offset"] = state.src.count("\n", 0, pos0) + 1
        return ok

    def _tracked_esc(state: Any, silent: bool) -> bool:
        pos0 = state.pos
        ok = _md_inline_escape(state, silent)
        if ok and not silent and state.tokens and state.tokens[-1].type in ("softbreak", "hardbreak"):
            state.tokens[-1].meta["next_line_offset"] = state.src.count("\n", 0, pos0) + 1
        return ok

    md.inline.ruler.at("newline", _tracked_nl)
    md.inline.ruler.at("escape", _tracked_esc)
    return md


_CM_PARSER = _build_commonmark_parser()
_COUNTS_ANCHORED_RE = re.compile(
    r"^[ ]{0,3}(?P<em1>\*\*|__|)COUNTS:[ \t]*P0=(?P<p0>[0-9]+)[ \t]+P1=(?P<p1>[0-9]+)[ \t]+P2=(?P<p2>[0-9]+)[ \t]+P3=(?P<p3>[0-9]+)(?P=em1)[ \t]*$",
    re.I | re.ASCII,
)
_COUNTS_PLAIN_RE = re.compile(
    r"^[ \t]*COUNTS:[ \t]*P0=(?P<p0>[0-9]+)[ \t]+P1=(?P<p1>[0-9]+)[ \t]+P2=(?P<p2>[0-9]+)[ \t]+P3=(?P<p3>[0-9]+)[ \t]*$",
    re.I | re.ASCII,
)
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$", re.ASCII)
MIN_EVIDENCE_BYTES = 120


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _strict_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    return val if val >= 0 else None


def _is_sha64(val: Any) -> bool:
    return isinstance(val, str) and bool(_SHA64_RE.fullmatch(val))


def _parse_strict_utc(val: Any) -> dt.datetime | None:
    if not isinstance(val, str) or val != val.strip() or not _ISO_UTC_RE.fullmatch(val):
        return None
    try:
        return dt.datetime.fromisoformat(val[:-1] + "+00:00")
    except ValueError:
        return None


def parse_evidence_counts(evidence_text: str) -> tuple[dict[str, int], int]:
    """Parse strictly line-anchored ASCII `COUNTS:` trailers using the CommonMark 0.31.2 AST (`markdown-it-py`).

    Accepts standalone visual lines (plain text or single `**...**`/`__...__` strong span) inside non-blockquote
    paragraphs (`bq_depth == 0`) whose exact corresponding raw source line is column-0..3 anchored (`^[ ]{0,3}`).
    All fenced/indented code blocks, blockquotes (including lazy continuations), list-contained fences and
    HTML blocks, HTML blocks (Types 1-7), inline HTML comments, inline code spans, headings, and indented
    continuation lines (4+ spaces / leading tab) are excluded per CommonMark 0.31.2.
    """
    src = evidence_text or ""
    raw_lines = re.split(r"\r\n|\r|\n", src)
    tokens = _CM_PARSER.parse(src)
    matches: list[tuple[str, str, str, str]] = []

    def _check_visual_line(line_toks: list[Any], raw_line_idx: int) -> None:
        non_empty = [t for t in line_toks if not (t.type == "text" and t.content == "")]
        candidate: str | None = None
        if len(non_empty) == 1 and non_empty[0].type == "text":
            candidate = non_empty[0].content
        elif (
            len(non_empty) == 3
            and non_empty[0].type == "strong_open"
            and non_empty[1].type == "text"
            and non_empty[2].type == "strong_close"
        ):
            candidate = non_empty[1].content
        if candidate is None:
            return
        m_cand = _COUNTS_PLAIN_RE.match(candidate)
        if m_cand is None:
            return
        if 0 <= raw_line_idx < len(raw_lines):
            m_raw = _COUNTS_ANCHORED_RE.match(raw_lines[raw_line_idx])
            if m_raw is not None:
                cand_tuple = (m_cand.group("p0"), m_cand.group("p1"), m_cand.group("p2"), m_cand.group("p3"))
                raw_tuple = (m_raw.group("p0"), m_raw.group("p1"), m_raw.group("p2"), m_raw.group("p3"))
                if raw_tuple == cand_tuple:
                    matches.append(raw_tuple)

    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        # Strict CommonMark 0.31.2 top-level paragraph isolation (`tok.level == 0`):
        # automatically excludes blockquotes, lists/list-items, fences, HTML blocks, and nested containers.
        if (
            tok.type == "paragraph_open"
            and tok.level == 0
            and i + 1 < n
            and tokens[i + 1].type == "inline"
            and tok.map is not None
        ):
            l_start = tok.map[0]
            cur_line = l_start
            line_toks: list[Any] = []
            for ch in (tokens[i + 1].children or []):
                if ch.type in ("softbreak", "hardbreak"):
                    _check_visual_line(line_toks, cur_line)
                    next_off = ch.meta.get("next_line_offset")
                    cur_line = (l_start + next_off) if isinstance(next_off, int) else (cur_line + 1)
                    line_toks = []
                else:
                    line_toks.append(ch)
            _check_visual_line(line_toks, cur_line)
        i += 1

    if not matches:
        raise ValueError("Evidence report missing mandatory line-anchored 'COUNTS: P0=<n> P1=<n> P2=<n> P3=<n>' trailer(s).")
    totals = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for p0, p1, p2, p3 in matches:
        totals["P0"] += int(p0)
        totals["P1"] += int(p1)
        totals["P2"] += int(p2)
        totals["P3"] += int(p3)
    return totals, len(matches)


def _compute_wave_hash(entry: dict[str, Any]) -> str:
    payload = {k: v for k, v in entry.items() if k != "wave_sha256"}
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(raw)


def _fsync_parent_dir_posix(parent: Path) -> None:
    """Sync parent directory entry on POSIX after os.replace for crash durability."""
    if os.name == "nt":
        return
    try:
        dir_fd = os.open(str(parent), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _atomic_write_json(path: Path, obj: dict[str, Any]) -> None:
    _assert_no_reparse(path, "json output")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    data = (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        tmp_fd = os.open(str(tmp), tmp_flags, 0o600)
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _assert_no_reparse(path, "json output")
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp, path)
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                time.sleep(0.05 * (attempt + 1))
        if last_err is not None:
            raise last_err
        _fsync_parent_dir_posix(path.parent)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _is_reparse_or_junction(p: Path) -> bool:
    if p.is_symlink():
        return True
    if hasattr(p, "is_junction") and p.is_junction():
        return True
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise RuntimeError(f"Failed to lstat path: {p}") from exc
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)


def _assert_no_reparse(p: Path, label: str) -> None:
    abs_p = p.absolute()
    for anc in (abs_p, *abs_p.parents):
        if anc.parent == anc:
            break
        if _is_reparse_or_junction(anc):
            raise RuntimeError(f"Symlink/junction/reparse disallowed for {label} or ancestor: {anc}")


def _read_bytes_nofollow(p: Path, label: str) -> bytes:
    _assert_no_reparse(p, label)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Non-regular file disallowed for {label}: {p}")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks)
    finally:
        os.close(fd)


class _ExclusiveLock:
    """FD-bound OS advisory exclusive lock (msvcrt.locking on Windows, fcntl.flock on POSIX).

    Never unlinks or renames the lockfile, eliminating stale-lock DoS, quarantine-rename races,
    live-PID age reclamation, and __exit__ read-check-unlink TOCTOU windows completely: the OS
    kernel releases the lock automatically on fd close or abrupt process crash.
    """

    def __init__(self, lock_path: Path, timeout_s: float = 10.0) -> None:
        self.lock_path = lock_path
        self.timeout_s = timeout_s
        self._fd: int | None = None

    def __enter__(self) -> "_ExclusiveLock":
        _assert_no_reparse(self.lock_path, "lockfile")
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.lock_path), flags)
        deadline = time.monotonic() + self.timeout_s
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise RuntimeError(f"Non-regular file disallowed for lockfile: {self.lock_path}")
            if os.name == "nt":
                import msvcrt
                while True:
                    try:
                        # Ensure lockfile has >=1 byte to lock byte 0 deterministically;
                        # keep inside retry loop because Windows msvcrt locking is mandatory on byte 0.
                        if os.fstat(fd).st_size == 0:
                            os.lseek(fd, 0, os.SEEK_SET)
                            os.write(fd, b"0")
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        is_contention = (
                            isinstance(exc, PermissionError)
                            or exc.errno in (errno.EACCES, errno.EDEADLK)
                            or getattr(exc, "winerror", None) in (5, 32, 33)
                        )
                        if not is_contention:
                            raise
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring OS advisory lock: {self.lock_path}")
                        time.sleep(0.05)
            else:
                import fcntl
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring OS advisory lock: {self.lock_path}")
                        time.sleep(0.05)
            self._fd = fd
            return self
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

    def __exit__(self, *_exc: Any) -> None:
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def load_ledger(path: Path) -> dict[str, Any]:
    try:
        raw = _read_bytes_nofollow(path, "ledger")
    except FileNotFoundError:
        return {
            "schema": "convergence_5wave_p0_p3.v3",
            "required_clean_streak": REQUIRED_CLEAN_STREAK,
            "waves": [],
        }
    data = json.loads(raw.decode("utf-8-sig", errors="strict"))
    if not isinstance(data, dict):
        raise ValueError(f"Ledger JSON root must be an object, got {type(data).__name__}")
    return data


def evaluate_convergence(ledger: dict[str, Any]) -> dict[str, Any]:
    """Deterministically recompute clean_streak, hash-chain, UTC monotonicity & verdict."""
    if not isinstance(ledger, dict):
        return {
            "schema": "convergence_5wave_verdict.v3",
            "ok": False,
            "verdict": "LEDGER_TAMPERED_OR_INVALID",
            "required_clean_streak": REQUIRED_CLEAN_STREAK,
            "current_clean_streak": 0,
            "max_clean_streak": 0,
            "total_waves": 0,
            "tail_code_and_evidence_consistent": False,
            "cumulative_findings": {s: 0 for s in VALID_SEVERITIES},
            "invalid_waves": [f"ledger:root_not_a_dict({type(ledger).__name__})"],
        }
    raw_req = _strict_nonneg_int(ledger.get("required_clean_streak"))
    invalid_waves: list[str] = []
    if raw_req is None or raw_req < REQUIRED_CLEAN_STREAK:
        invalid_waves.append(f"ledger:required_clean_streak_below_floor({ledger.get('required_clean_streak')!r}<{REQUIRED_CLEAN_STREAK})")
        req = REQUIRED_CLEAN_STREAK
    else:
        req = raw_req

    raw_waves = ledger.get("waves")
    if not isinstance(raw_waves, list):
        invalid_waves.append(f"ledger:waves_not_a_list({type(raw_waves).__name__})")
        waves: list[Any] = []
    else:
        waves = raw_waves

    streak = 0
    max_streak = 0
    total_findings = {s: 0 for s in VALID_SEVERITIES}
    seen_wave_ids: set[str] = set()
    seen_ev_shas: set[str] = set()
    prev_hash = "0" * 64
    prev_ts: dt.datetime | None = None

    for idx, w in enumerate(waves, 1):
        if not isinstance(w, dict):
            invalid_waves.append(f"wave_{idx}:not_a_dict")
            streak = 0
            continue
        raw_wid = w.get("wave_id")
        if not isinstance(raw_wid, str) or not raw_wid.strip() or raw_wid != raw_wid.strip():
            invalid_waves.append(f"wave_{idx}:invalid_or_empty_wave_id")
            streak = 0
            continue
        wid = raw_wid
        if wid in seen_wave_ids:
            invalid_waves.append(f"{wid}:duplicate_wave_id")
            streak = 0
            continue
        seen_wave_ids.add(wid)

        # Verify cryptographic hash chain
        expected_prev = str(w.get("prev_wave_sha256") or "")
        recorded_hash = str(w.get("wave_sha256") or "")
        computed_hash = _compute_wave_hash(w)
        if expected_prev != prev_hash or recorded_hash != computed_hash or not _is_sha64(recorded_hash):
            invalid_waves.append(f"{wid}:hash_chain_mismatch")
            streak = 0
            continue
        prev_hash = recorded_hash

        # Verify strict UTC ISO-8601 timestamp and monotonic non-decreasing order
        rec_ts = _parse_strict_utc(w.get("recorded_utc"))
        if rec_ts is None:
            invalid_waves.append(f"{wid}:invalid_recorded_utc")
            streak = 0
            continue
        if prev_ts is not None and rec_ts < prev_ts:
            invalid_waves.append(f"{wid}:non_monotonic_recorded_utc")
            streak = 0
            continue
        prev_ts = rec_ts

        counts = w.get("counts") if isinstance(w.get("counts"), dict) else {}
        p0 = _strict_nonneg_int(counts.get("P0"))
        p1 = _strict_nonneg_int(counts.get("P1"))
        p2 = _strict_nonneg_int(counts.get("P2"))
        p3 = _strict_nonneg_int(counts.get("P3"))
        wcnt = _strict_nonneg_int(w.get("workers_count"))
        tcnt = _strict_nonneg_int(w.get("evidence_trailers_count"))
        if None in (p0, p1, p2, p3) or wcnt is None or wcnt < 1:
            invalid_waves.append(f"{wid}:invalid_counts_or_workers")
            streak = 0
            continue
        if tcnt is None or tcnt != wcnt:
            invalid_waves.append(f"{wid}:evidence_trailers_count_mismatch({tcnt}!={wcnt})")
            streak = 0
            continue

        assert p0 is not None and p1 is not None and p2 is not None and p3 is not None
        total_findings["P0"] += p0
        total_findings["P1"] += p1
        total_findings["P2"] += p2
        total_findings["P3"] += p3

        ev_sha_raw = w.get("evidence_sha256")
        code_sha_raw = w.get("code_sha256")
        if not _is_sha64(ev_sha_raw) or not _is_sha64(code_sha_raw):
            invalid_waves.append(f"{wid}:invalid_sha256_format")
            streak = 0
            continue
        ev_sha = str(ev_sha_raw).lower()
        if ev_sha in seen_ev_shas:
            invalid_waves.append(f"{wid}:duplicate_evidence_sha256")
            streak = 0
            continue
        seen_ev_shas.add(ev_sha)

        dqg_ok = w.get("dqg_passed") is True
        tests_ok = w.get("tests_passed") is True
        blind_ok = w.get("blind_red_team_verified") is True
        ev_bound_ok = w.get("evidence_counts_verified") is True

        is_clean = (
            p0 == 0
            and p1 == 0
            and p2 == 0
            and p3 == 0
            and dqg_ok
            and tests_ok
            and blind_ok
            and ev_bound_ok
        )
        if is_clean:
            streak += 1
            if streak > max_streak:
                max_streak = streak
        else:
            streak = 0

    tail_code_consistent = False
    if streak >= req and len(waves) >= req:
        tail_shas = {str(w.get("code_sha256") or "").lower() for w in waves[-req:]}
        tail_wave_ids = [str(w.get("wave_id") or "") for w in waves[-req:]]
        tail_ev_shas = {str(w.get("evidence_sha256") or "").lower() for w in waves[-req:]}
        tail_code_consistent = (
            len(tail_shas) == 1
            and len(set(tail_wave_ids)) == req
            and len(tail_ev_shas) == req
        )

    converged = (streak >= req) and tail_code_consistent and not invalid_waves
    if invalid_waves:
        verdict = "LEDGER_TAMPERED_OR_INVALID"
    elif converged:
        verdict = "CONVERGED_5_CLEAN_WAVES_ZERO_P0_P3"
    else:
        verdict = "CONTINUE_WAVES"
    return {
        "schema": "convergence_5wave_verdict.v3",
        "ok": converged,
        "verdict": verdict,
        "required_clean_streak": req,
        "current_clean_streak": streak,
        "max_clean_streak": max_streak,
        "total_waves": len(waves),
        "tail_code_and_evidence_consistent": tail_code_consistent,
        "cumulative_findings": total_findings,
        "invalid_waves": invalid_waves,
    }


def append_wave(
    ledger_path: Path,
    *,
    wave_id: str,
    code_sha256: str,
    evidence_path: Path,
    p0: int,
    p1: int,
    p2: int,
    p3: int,
    dqg_passed: bool,
    tests_passed: bool,
    blind_red_team_verified: bool,
    workers_count: int,
    notes: str = "",
    pre_commit_check: Callable[[], None] | None = None,
) -> dict[str, Any]:
    if not isinstance(wave_id, str) or not wave_id.strip():
        raise ValueError(f"wave_id must be a non-empty string, got {wave_id!r}")
    wid_clean = wave_id.strip()

    for name, val in (("p0", p0), ("p1", p1), ("p2", p2), ("p3", p3), ("workers_count", workers_count)):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"Invalid integer for {name}: {val!r}")
    if workers_count < 1:
        raise ValueError("workers_count must be >= 1")

    for bname, bval in (
        ("dqg_passed", dqg_passed),
        ("tests_passed", tests_passed),
        ("blind_red_team_verified", blind_red_team_verified),
    ):
        if not isinstance(bval, bool):
            raise ValueError(f"{bname} must be a strict bool, got {bval!r}")

    if not _is_sha64(code_sha256):
        raise ValueError(f"code_sha256 must be 64 lowercase hex chars, got {code_sha256!r}")
    code_sha_norm = code_sha256
    _assert_no_reparse(ledger_path, "ledger")
    _assert_no_reparse(evidence_path, "evidence")
    if not evidence_path.is_file():
        raise FileNotFoundError(f"Wave evidence file missing: {evidence_path}")

    expected_map = {"P0": p0, "P1": p1, "P2": p2, "P3": p3}
    lock_path = ledger_path.with_suffix(ledger_path.suffix + ".lock")
    with _ExclusiveLock(lock_path):
        _assert_no_reparse(ledger_path, "ledger")
        # Read, validate, and hash evidence_path strictly INSIDE the exclusive lock (eliminates evidence TOCTOU)
        raw_bytes = _read_bytes_nofollow(evidence_path, "evidence")
        if len(raw_bytes) < MIN_EVIDENCE_BYTES:
            raise ValueError(f"Evidence file too small ({len(raw_bytes)}B < {MIN_EVIDENCE_BYTES}B)")
        ev_text = raw_bytes.decode("utf-8-sig", errors="strict")
        parsed_counts, trailer_count = parse_evidence_counts(ev_text)
        if trailer_count != workers_count:
            raise ValueError(
                f"Evidence report has {trailer_count} line-anchored COUNTS trailer(s), expected exactly workers_count ({workers_count})."
            )
        if parsed_counts != expected_map:
            raise ValueError(
                f"Evidence COUNTS mismatch: report sums to {parsed_counts}, caller supplied {expected_map}."
            )
        ev_sha = sha256_bytes(raw_bytes)
        ledger = load_ledger(ledger_path)
        pre_verdict = evaluate_convergence(ledger)
        if pre_verdict["invalid_waves"]:
            raise RuntimeError(f"Refusing to append to tampered/invalid ledger: {pre_verdict['invalid_waves']}")
        waves = ledger.get("waves")
        if not isinstance(waves, list):
            raise RuntimeError("Refusing to append: ledger 'waves' is not a list")
        if any(str(w.get("wave_id") or "").strip() == wid_clean for w in waves):
            raise ValueError(f"Duplicate wave_id: {wid_clean}")
        if any(str(w.get("evidence_sha256") or "").lower() == ev_sha for w in waves):
            raise ValueError(f"Duplicate evidence_sha256: {ev_sha}")
        prev_hash = str(waves[-1].get("wave_sha256") or "") if waves else ("0" * 64)
        now_dt = dt.datetime.now(dt.timezone.utc)
        now_utc = now_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if waves:
            prev_ts = _parse_strict_utc(waves[-1].get("recorded_utc"))
            if prev_ts is not None and now_dt < prev_ts:
                raise RuntimeError(
                    f"System clock stepped backward ({now_utc} < prior wave {waves[-1].get('recorded_utc')}); refusing to poison ledger."
                )
        entry: dict[str, Any] = {
            "wave_id": wid_clean,
            "recorded_utc": now_utc,
            "prev_wave_sha256": prev_hash,
            "code_sha256": code_sha_norm,
            "evidence_file": str(evidence_path.name),
            "evidence_sha256": ev_sha,
            "evidence_trailers_count": trailer_count,
            "evidence_counts_verified": True,
            "counts": expected_map,
            "dqg_passed": dqg_passed,
            "tests_passed": tests_passed,
            "blind_red_team_verified": blind_red_team_verified,
            "workers_count": workers_count,
            "notes": str(notes)[:500],
        }
        entry["wave_sha256"] = _compute_wave_hash(entry)
        if pre_commit_check is not None:
            pre_commit_check()
        waves.append(entry)
        _atomic_write_json(ledger_path, ledger)
        return evaluate_convergence(ledger)
