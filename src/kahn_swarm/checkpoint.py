"""Crash-safe JSONL WAL CheckpointStore v3.1 for Kahn Swarm.

100% stdlib, Windows+POSIX safe:
- Strict UTF-8 binary framing (never errors='replace').
- Symlink / NTFS reparse-point rejection + regular-file verification (O_NOFOLLOW / S_ISREG).
- Cross-process OS mutex synchronization (_worklock_os_mutex) + post-open fstat sizing.
- Read-only scan pass ('rb') with on-demand 'r+b' torn-tail self-healing + strict os.fsync().
- Per-entry payload_sha256 + entry_sha256 verified with hmac.compare_digest.
- Input-fingerprint validation (preserves _kahn_upstream* digests; auto-invalidates stale entries).
- Transitive DAG dependency invalidation across depends_on edges (fail-closed on malformed depends_on).
- Legacy v2 migration strictly opt-in (allow_legacy_v2=False by default) and cannot override v3 records.
- Explicit error return (ok, err_msg) on append (never silent exception swallow).
"""
from __future__ import annotations

from dataclasses import dataclass
import errno
import hashlib
import hmac
import os
from pathlib import Path
import stat
import sys
import threading
from typing import Any

from kahn_swarm.contracts import canonical_json_bytes, strict_json_loads
from kahn_swarm.toggle import _worklock_os_mutex

SCHEMA_V3: int = 3
_HEX64 = frozenset("0123456789abcdef")
_NON_SYNCABLE_ERRNOS = frozenset(
    e for e in (getattr(errno, "EINVAL", None), getattr(errno, "ENOTSUP", None), getattr(errno, "EOPNOTSUPP", None))
    if e is not None
)


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in _HEX64 for c in val)


def _reject_symlink_or_reparse(path: Path) -> None:
    """Reject symlinks and Windows NTFS reparse points/junctions before opening."""
    try:
        lst = os.lstat(str(path))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(lst.st_mode):
        raise OSError(errno.ELOOP, f"Checkpoint path must not be a symlink: {path}")
    if sys.platform == "win32":
        attrs = getattr(lst, "st_file_attributes", 0)
        reparse_tag = getattr(lst, "st_reparse_tag", 0)
        if (attrs & 0x0400) or reparse_tag:
            raise OSError(errno.ELOOP, f"Checkpoint path must not be a reparse point/junction: {path}")
    if not stat.S_ISREG(lst.st_mode):
        raise OSError(errno.EINVAL, f"Checkpoint path is not a regular file: {path}")


def _open_regular_file(path: Path, flags: int, mode: int = 0o600) -> int:
    """Open regular file safely with O_NOFOLLOW (POSIX), O_BINARY (Windows), and fstat S_ISREG check."""
    _reject_symlink_or_reparse(path)
    open_flags = flags | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), open_flags, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"Checkpoint target is not a regular file: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def _strict_fsync(fd: int) -> None:
    """Fsync descriptor, propagating real I/O durability errors (EIO/ENOSPC/EDQUOT)."""
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno in _NON_SYNCABLE_ERRNOS:
            return
        raise


@dataclass(frozen=True)
class CheckpointLoadReport:
    """Summary of crash-safe checkpoint load, self-healing, and invalidation."""

    valid: dict[str, dict[str, Any]]
    invalidated_input: int
    invalidated_dag: int
    corrupt_dropped: int
    torn_bytes_truncated: int
    legacy_v2_migrated: int

    def to_metrics(self) -> dict[str, int]:
        return {
            "valid": len(self.valid),
            "invalidated_input": self.invalidated_input,
            "invalidated_dag": self.invalidated_dag,
            "corrupt_dropped": self.corrupt_dropped,
            "torn_bytes_truncated": self.torn_bytes_truncated,
            "legacy_v2_migrated": self.legacy_v2_migrated,
        }


class CheckpointStore:
    """Crash-safe JSONL WAL checkpoint store with SHA-256 & DAG closure validation."""

    def __init__(
        self,
        path: Path | None,
        *,
        fsync: bool = True,
        allow_legacy_v2: bool = False,
    ) -> None:
        self.path: Path | None = Path(path) if path is not None else None
        self.fsync: bool = bool(fsync)
        self.allow_legacy_v2: bool = bool(allow_legacy_v2)
        self._lock = threading.RLock()
        self.append_errors: list[str] = []

    @staticmethod
    def canonical_bytes(obj: Any) -> bytes:
        return canonical_json_bytes(obj)

    @staticmethod
    def task_fingerprint(task_obj: dict[str, Any], *, contract_salt: str = "") -> str:
        """Compute deterministic SHA-256 hex digest of canonical task payload + contract_salt."""
        # Exclude ephemeral runtime metadata keys starting with _kahn_ except _kahn_upstream* digests
        cleaned: dict[str, Any] = {}
        for k, v in task_obj.items():
            ks = str(k)
            if ks.startswith("_kahn_") and not ks.startswith("_kahn_upstream"):
                continue
            if ks.startswith("_kahn_upstream") and isinstance(v, dict):
                norm_up: dict[str, Any] = {}
                for uk, uv in v.items():
                    if isinstance(uv, dict):
                        norm_up[str(uk)] = {
                            fk: fv for fk, fv in uv.items() if str(fk) != "resumed"
                        }
                    else:
                        norm_up[str(uk)] = uv
                cleaned[ks] = norm_up
            else:
                cleaned[ks] = v
        payload = {"task": cleaned, "salt": str(contract_salt or "")}
        return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()

    @staticmethod
    def _build_entry_envelope(
        node_id: str,
        result: dict[str, Any],
        *,
        input_sha256: str,
        deps: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        clean_res = dict(result)
        clean_res["id"] = str(node_id)
        payload_sha = hashlib.sha256(canonical_json_bytes(clean_res)).hexdigest()
        core = {
            "schema_v": SCHEMA_V3,
            "node_id": str(node_id),
            "input_sha256": str(input_sha256),
            "deps": sorted(str(d) for d in deps),
            "payload_sha256": payload_sha,
            "result": clean_res,
        }
        entry_sha = hashlib.sha256(canonical_json_bytes(core)).hexdigest()
        core["entry_sha256"] = entry_sha
        return core

    def load_and_heal(
        self,
        planned: list[tuple[int, str, dict[str, Any]]],
        *,
        contract_salt: str = "",
        upstream_valid_ids: set[str] | None = None,
    ) -> CheckpointLoadReport:
        """Load checkpoint WAL, truncate torn EOF tail, verify SHA-256 & DAG closure."""
        with self._lock:
            if self.path is None:
                return CheckpointLoadReport(
                    valid={},
                    invalidated_input=0,
                    invalidated_dag=0,
                    corrupt_dropped=0,
                    torn_bytes_truncated=0,
                    legacy_v2_migrated=0,
                )

            planned_by_id: dict[str, dict[str, Any]] = {wid: task_obj for _, wid, task_obj in planned}

            # Validate planned depends_on types fail-closed before fingerprinting or disk I/O
            deps_map: dict[str, list[str]] = {}
            for _, wid, task_obj in planned:
                raw_deps = task_obj.get("depends_on")
                if raw_deps is None:
                    deps_map[wid] = []
                elif isinstance(raw_deps, (list, tuple)):
                    deps_map[wid] = [
                        str(d) for d in raw_deps if d not in (None, "") and not isinstance(d, bool)
                    ]
                else:
                    raise ValueError(
                        f"Invalid depends_on for node {wid!r}: expected list/tuple, got {type(raw_deps).__name__}"
                    )

            expected_fp: dict[str, str] = {
                wid: self.task_fingerprint(task_obj, contract_salt=contract_salt)
                for wid, task_obj in planned_by_id.items()
            }

            raw_candidates: dict[str, dict[str, Any]] = {}
            v3_seen_nids: set[str] = set()
            invalidated_input_nids: set[str] = set()
            corrupt_dropped = 0
            torn_bytes_truncated = 0
            legacy_v2_migrated = 0

            # Fast non-mutating check when path doesn't exist yet (avoid creating parent/mutex unnecessarily)
            try:
                os.lstat(str(self.path))
            except FileNotFoundError:
                return CheckpointLoadReport(
                    valid={},
                    invalidated_input=0,
                    invalidated_dag=0,
                    corrupt_dropped=0,
                    torn_bytes_truncated=0,
                    legacy_v2_migrated=0,
                )

            _reject_symlink_or_reparse(self.path)

            with _worklock_os_mutex(self.path):
                try:
                    fd_ro = _open_regular_file(self.path, os.O_RDONLY)
                except FileNotFoundError:
                    return CheckpointLoadReport(
                        valid={},
                        invalidated_input=0,
                        invalidated_dag=0,
                        corrupt_dropped=0,
                        torn_bytes_truncated=0,
                        legacy_v2_migrated=0,
                    )

                last_good_offset = 0
                has_torn_tail = False
                file_size = 0

                with os.fdopen(fd_ro, "rb") as fh:
                    file_size = os.fstat(fh.fileno()).st_size
                    pos = 0
                    while True:
                        line_bytes = fh.readline()
                        if not line_bytes:
                            break
                        line_end = pos + len(line_bytes)
                        ends_with_nl = line_bytes.endswith(b"\n")
                        stripped = line_bytes.rstrip(b"\r\n")
                        if not stripped:
                            if ends_with_nl:
                                last_good_offset = line_end
                            else:
                                has_torn_tail = True
                            pos = line_end
                            continue

                        if not ends_with_nl:
                            # Partial final line lacking '\n' -> torn tail; never keep or fuse
                            has_torn_tail = True
                            pos = line_end
                            break

                        try:
                            text = stripped.decode("utf-8", errors="strict")
                            rec = strict_json_loads(text)
                        except Exception:
                            corrupt_dropped += 1
                            if line_end == file_size:
                                has_torn_tail = True
                                break
                            pos = line_end
                            continue

                        if not isinstance(rec, dict):
                            corrupt_dropped += 1
                            if line_end == file_size:
                                has_torn_tail = True
                                break
                            pos = line_end
                            continue

                        # Advance last_good_offset only for structurally valid newline-terminated records
                        if rec.get("schema_v") == SCHEMA_V3:
                            ok_rec, nid, res_obj, inp_sha = self._verify_v3_record(rec)
                            if not ok_rec:
                                corrupt_dropped += 1
                                if line_end == file_size:
                                    has_torn_tail = True
                                    break
                                pos = line_end
                                continue
                            last_good_offset = line_end
                            v3_seen_nids.add(nid)
                            if nid in planned_by_id:
                                if hmac.compare_digest(
                                    inp_sha.encode("utf-8"), expected_fp[nid].encode("utf-8")
                                ):
                                    raw_candidates[nid] = res_obj
                                    invalidated_input_nids.discard(nid)
                                else:
                                    invalidated_input_nids.add(nid)
                                    raw_candidates.pop(nid, None)
                        elif "schema_v" not in rec:
                            # Legacy v2 line: {"id": ..., "ok": true, ...}
                            if not self.allow_legacy_v2 or str(contract_salt or "") != "":
                                corrupt_dropped += 1
                                pos = line_end
                                continue
                            raw_id = rec.get("id")
                            if (
                                not isinstance(raw_id, str)
                                or not raw_id
                                or rec.get("ok") is not True
                                or bool(rec.get("skipped", False))
                            ):
                                pos = line_end
                                last_good_offset = line_end
                                continue
                            nid = raw_id
                            if nid in v3_seen_nids:
                                # Never let legacy v2 overwrite a v3 record or resurface an invalidated node
                                corrupt_dropped += 1
                                pos = line_end
                                continue
                            last_good_offset = line_end
                            if nid in planned_by_id:
                                clean = dict(rec)
                                clean["id"] = nid
                                clean["skipped"] = False
                                raw_candidates[nid] = clean
                                legacy_v2_migrated += 1
                        else:
                            corrupt_dropped += 1

                        pos = line_end

                if has_torn_tail and last_good_offset < file_size:
                    fd_rw = _open_regular_file(self.path, os.O_RDWR)
                    with os.fdopen(fd_rw, "r+b") as fh_rw:
                        cur_size = os.fstat(fh_rw.fileno()).st_size
                        if last_good_offset < cur_size:
                            torn_bytes_truncated = cur_size - last_good_offset
                            fh_rw.seek(last_good_offset)
                            fh_rw.truncate(last_good_offset)
                            fh_rw.flush()
                            if self.fsync:
                                _strict_fsync(fh_rw.fileno())

            # Transitive DAG closure invalidation across planned nodes
            invalidated_dag = 0
            valid: dict[str, dict[str, Any]] = dict(raw_candidates)

            # Fixed-point eviction: evict any node whose planned upstream dep is not valid
            changed = True
            while changed:
                changed = False
                for wid in list(valid.keys()):
                    for dep in deps_map.get(wid, []):
                        dep_in_plan = dep in planned_by_id
                        dep_ok = (dep in valid) if dep_in_plan else (
                            True if upstream_valid_ids is None else (dep in upstream_valid_ids)
                        )
                        if not dep_ok:
                            del valid[wid]
                            invalidated_dag += 1
                            changed = True
                            break

            return CheckpointLoadReport(
                valid=valid,
                invalidated_input=len(invalidated_input_nids),
                invalidated_dag=invalidated_dag,
                corrupt_dropped=corrupt_dropped,
                torn_bytes_truncated=torn_bytes_truncated,
                legacy_v2_migrated=legacy_v2_migrated,
            )

    @staticmethod
    def _verify_v3_record(rec: dict[str, Any]) -> tuple[bool, str, dict[str, Any], str]:
        node_id = rec.get("node_id")
        input_sha = rec.get("input_sha256")
        payload_sha = rec.get("payload_sha256")
        entry_sha = rec.get("entry_sha256")
        deps = rec.get("deps")
        result = rec.get("result")
        if not isinstance(node_id, str) or not node_id:
            return False, "", {}, ""
        if not (_is_hex64(input_sha) and _is_hex64(payload_sha) and _is_hex64(entry_sha)):
            return False, "", {}, ""
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            return False, "", {}, ""
        if not isinstance(result, dict):
            return False, "", {}, ""
        if result.get("ok") is not True or bool(result.get("skipped", False)):
            return False, "", {}, ""
        try:
            calc_payload_sha = hashlib.sha256(canonical_json_bytes(result)).hexdigest()
            if not hmac.compare_digest(payload_sha.encode("utf-8"), calc_payload_sha.encode("utf-8")):
                return False, "", {}, ""
            core = {
                "schema_v": SCHEMA_V3,
                "node_id": node_id,
                "input_sha256": input_sha,
                "deps": deps,
                "payload_sha256": payload_sha,
                "result": result,
            }
            calc_entry_sha = hashlib.sha256(canonical_json_bytes(core)).hexdigest()
            if not hmac.compare_digest(entry_sha.encode("utf-8"), calc_entry_sha.encode("utf-8")):
                return False, "", {}, ""
        except Exception:
            return False, "", {}, ""
        clean_res = dict(result)
        clean_res["id"] = node_id
        return True, node_id, clean_res, input_sha

    def append(
        self,
        node_id: str,
        result: dict[str, Any],
        *,
        input_sha256: str,
        deps: tuple[str, ...] = (),
    ) -> tuple[bool, str]:
        """Append one verified v3 WAL record; returns (True, '') or (False, err_msg)."""
        if self.path is None:
            return True, ""
        with self._lock:
            try:
                if not isinstance(node_id, str) or not node_id:
                    raise ValueError("node_id must be a non-empty string")
                if not _is_hex64(input_sha256):
                    raise ValueError("input_sha256 must be a 64-char lowercase hex string")
                if not isinstance(result, dict):
                    raise ValueError("result must be a dict")
                if result.get("ok") is not True or bool(result.get("skipped", False)):
                    raise ValueError("result must have ok=True and skipped=False")

                env = self._build_entry_envelope(
                    node_id,
                    result,
                    input_sha256=input_sha256,
                    deps=deps,
                )
                raw = canonical_json_bytes(env) + b"\n"
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with _worklock_os_mutex(self.path):
                    # Guard against torn tail without trailing newline so new v3 record never fuses
                    need_leading_nl = False
                    try:
                        fd_r = _open_regular_file(self.path, os.O_RDONLY)
                        with os.fdopen(fd_r, "rb") as fh_r:
                            fh_r.seek(0, os.SEEK_END)
                            if fh_r.tell() > 0:
                                fh_r.seek(-1, os.SEEK_END)
                                if fh_r.read(1) != b"\n":
                                    need_leading_nl = True
                    except FileNotFoundError:
                        pass
                    payload = (b"\n" + raw) if need_leading_nl else raw
                    fd = _open_regular_file(
                        self.path,
                        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                        0o600,
                    )
                    with os.fdopen(fd, "ab") as fh:
                        fh.write(payload)
                        fh.flush()
                        if self.fsync:
                            _strict_fsync(fh.fileno())
                return True, ""
            except Exception as exc:
                msg = f"{type(exc).__name__}:{exc}"
                self.append_errors.append(msg)
                return False, msg
