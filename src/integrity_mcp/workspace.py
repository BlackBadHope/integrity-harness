"""workspace.py — Zero-Worktree Safe Workspace, Cross-Platform Path Jail, CAS Patch & 1-Click Rewind.

100% Python 3.12 stdlib. Enforces:
- Strict Windows + POSIX Path Jail (rejects .., symlinks/junctions escaping root, null bytes,
  UNC paths, NTFS Alternate Data Streams `file:stream`, Windows reserved device names, and
  protected dotfiles/secrets like .git, .env, .key, .bearer, .pem).
- Outbound secret redaction on all reads/searches/diffs.
- Inbound secret airlock blocking any patch that introduces new secret hashes.
- CAS (`expected_sha256`) atomic write via temp file + `os.replace` + SQLite pre-image checkpoint
  for 1-click CAS-verified rewind — zero `git worktree` needed for interactive workflows.
"""
from __future__ import annotations

import ctypes
import difflib
import os
import re
import secrets
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from integrity_mcp.crypto_utils import (
    find_secret_hashes,
    redact_secrets,
    sha256_hex,
    utc_ms,
)

MAX_READ_LINES = 400
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_SEARCH_FILES = 500

_WINDOWS_RESERVED_DEVICES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    }
)
_BLOCKED_SEGMENTS = frozenset(
    {
        ".git",
        ".env",
        ".kahn_kill",
        ".ssh",
        ".npmrc",
        ".netrc",
        ".pypirc",
        ".pgpass",
        ".aws",
        ".docker",
        ".kube",
        ".gnupg",
        ".my.cnf",
        ".htpasswd",
    }
)
_BLOCKED_PREFIXES = (".env.", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials")
_BLOCKED_SUFFIXES = frozenset({".bearer", ".key", ".pem", ".p12", ".pfx", ".token"})
_SHORT_83_RE = re.compile(r"^([A-Za-z0-9._-]+)~\d+(?:\.[^.]+)?$")
_SHORT_83_BLOCKED_STEMS = frozenset(
    {
        "GIT",
        "ENV",
        "SSH",
        "NPMRC",
        "NETRC",
        "PYPIRC",
        "PGPASS",
        "AWS",
        "DOCKER",
        "KUBE",
        "GNUPG",
        "ID_RSA",
        "ID_ED2",
        "ID_ECD",
        "CREDEN",
        "KAHN_K",
    }
)


def _normalize_segment(part: str) -> str:
    """Normalize trailing dots and whitespace per Windows path segment semantics (G4/M5)."""
    return part.rstrip(". \t\r\n").lower()


def _is_traversal_segment(part: str) -> bool:
    """Return True for '..' or trailing-dot/whitespace obfuscated parent traversal segments."""
    stripped_ws = part.strip(" \t\r\n")
    if stripped_ws == "..":
        return True
    return ".." in stripped_ws and stripped_ws.rstrip(". \t\r\n") == ""


def _has_blocked_suffix(part: str) -> bool:
    """Check protected credential suffixes after normalizing trailing dots/whitespace (M5)."""
    norm = _normalize_segment(part)
    if not norm:
        return False
    return any(norm.endswith(suf) for suf in _BLOCKED_SUFFIXES)


def _has_ntfs_ads(raw_path: str) -> bool:
    """Return True if path contains a colon outside a leading Windows drive specifier (M5)."""
    cleaned = raw_path.strip()
    check_ads = cleaned[2:] if (len(cleaned) >= 2 and cleaned[1] == ":" and cleaned[0].isalpha()) else cleaned
    return ":" in check_ads


def _split_cross_platform_parts(raw_path: str) -> list[str]:
    """Split a path on both forward slashes and backslashes across all OSes (M5)."""
    return [p for p in raw_path.replace("\\", "/").split("/") if p]


def _is_blocked_segment(part: str) -> bool:
    norm = _normalize_segment(part)
    if not norm:
        return False
    if norm in _BLOCKED_SEGMENTS:
        return True
    if any(norm.startswith(pref) for pref in _BLOCKED_PREFIXES):
        return True
    if _has_blocked_suffix(norm):
        return True
    m83 = _SHORT_83_RE.match(norm.upper())
    if m83:
        stem = m83.group(1).lstrip(".")
        if any(stem.startswith(bs) or bs.startswith(stem) for bs in _SHORT_83_BLOCKED_STEMS if len(stem) >= 3):
            return True
    return False


def _expand_windows_long_path(path: Path) -> Path:
    """Expand Windows 8.3 short paths when present on NTFS (G4)."""
    if os.name != "nt" or not path.exists():
        return path
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetLongPathNameW(str(path), buf, len(buf))
    if n > 0 and n < len(buf):
        return Path(buf.value)
    return path


class PathJailError(PermissionError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CasConflictError(RuntimeError):
    def __init__(self, message: str, *, expected_sha256: str, actual_sha256: str) -> None:
        super().__init__(message)
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256


class PathJail:
    """Fail-closed cross-platform workspace jail."""

    def __init__(self, workspace_root: Path) -> None:
        self.root = Path(workspace_root).expanduser().resolve()
        if not self.root.is_dir():
            raise ValueError(f"workspace_root is not an existing directory: {self.root}")

    def resolve_safe(self, raw_path: str, *, allow_dir: bool = False) -> Path:
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise PathJailError("JAIL_EMPTY_PATH", "Path must be a non-empty string")
        cleaned = raw_path.strip()
        if "\x00" in cleaned:
            raise PathJailError("JAIL_NULL_BYTE", "Null byte rejected in path")
        if cleaned.startswith(("\\\\", "//")):
            raise PathJailError("JAIL_UNC_BLOCKED", "UNC network paths are blocked")

        # Reject NTFS Alternate Data Streams (colon anywhere outside Windows drive letter C:\)
        if _has_ntfs_ads(cleaned):
            raise PathJailError("JAIL_ADS_BLOCKED", f"Colon / NTFS Alternate Data Stream blocked: {cleaned!r}")

        # Cross-platform raw segment pre-check (blocks backslash obfuscation on POSIX too, M5)
        for raw_part in _split_cross_platform_parts(cleaned):
            if _is_traversal_segment(raw_part):
                raise PathJailError("JAIL_TRAVERSAL", f"Parent traversal '..' blocked: {raw_path!r}")
            if _is_blocked_segment(raw_part):
                raise PathJailError("JAIL_SECRET_PATH", f"Protected path segment blocked: {raw_part!r}")

        p = Path(cleaned)
        candidate = p if p.is_absolute() else (self.root / p)

        # Reject symlinks/reparse points along every existing path prefix
        cur = self.root
        if p.is_absolute():
            # Verify candidate resolves inside root first
            try:
                rel_parts = candidate.resolve(strict=False).relative_to(self.root).parts
            except ValueError as exc:
                raise PathJailError("JAIL_ESCAPE", f"Path escapes workspace jail: {raw_path!r}") from exc
        else:
            rel_parts = p.parts

        for part in rel_parts:
            if not part or part == ".":
                continue
            norm = _normalize_segment(part)
            stem_upper = norm.split(".")[0].upper() if norm else ""
            if stem_upper in _WINDOWS_RESERVED_DEVICES:
                raise PathJailError("JAIL_RESERVED_DEVICE", f"Reserved Windows device name blocked: {part!r}")
            cur = cur / part
            if cur.is_symlink():
                raise PathJailError("JAIL_SYMLINK_BLOCKED", f"Symlink blocked in workspace jail: {part!r}")

        resolved = _expand_windows_long_path(candidate.resolve(strict=False))
        try:
            rel_resolved = resolved.relative_to(self.root)
        except ValueError as exc:
            raise PathJailError("JAIL_ESCAPE", f"Resolved path escapes workspace jail: {raw_path!r}") from exc

        for part in rel_resolved.parts:
            if _is_blocked_segment(part):
                raise PathJailError("JAIL_SECRET_PATH", f"Protected resolved path segment blocked: {part!r}")
        return resolved


class SafeWorkspace:
    """Zero-worktree safe workspace with CAS atomic patching and SQLite checkpoint rewind."""

    def __init__(self, workspace_root: Path, db_path: Path) -> None:
        self.jail = PathJail(workspace_root)
        self.root = self.jail.root
        self.db_path = Path(db_path).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _connect(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA busy_timeout=5000")
            if write:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            if write and conn.in_transaction:
                conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect(write=True) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS patch_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    rel_path TEXT NOT NULL,
                    before_sha256 TEXT NOT NULL,
                    after_sha256 TEXT NOT NULL,
                    new_content TEXT NOT NULL,
                    unified_diff TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPLIED', 'EXPIRED')),
                    created_at_ms INTEGER NOT NULL
                ) STRICT;

                CREATE TABLE IF NOT EXISTS file_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    rel_path TEXT NOT NULL,
                    before_sha256 TEXT NOT NULL,
                    after_sha256 TEXT NOT NULL,
                    before_content TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    rewound_at_ms INTEGER
                ) STRICT;
                """
            )

    def workspace_fingerprint(self) -> str:
        """Deterministic SHA-256 fingerprint over tracked non-hidden workspace files."""
        entries: list[str] = []
        count = 0
        for p in sorted(self.root.rglob("*")):
            if count >= 1000:
                break
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(self.root)
            parts_low = {pt.lower() for pt in rel.parts}
            if parts_low & {".git", "__pycache__", "node_modules", ".venv", ".pytest_cache"}:
                continue
            if any(_is_blocked_segment(pt) for pt in rel.parts):
                continue
            try:
                st = p.stat()
                if st.st_size > MAX_FILE_BYTES:
                    continue
                digest = sha256_hex(p.read_bytes())
                entries.append(f"{rel.as_posix()}:{digest}")
                count += 1
            except OSError:
                continue
        return sha256_hex("\n".join(entries))

    def read_file(self, *, path: str, start_line: int = 1, end_line: int = 200) -> dict[str, Any]:
        p = self.jail.resolve_safe(path)
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {path}")
        if p.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"File exceeds {MAX_FILE_BYTES} bytes limit")
        raw_bytes = p.read_bytes()
        file_sha = sha256_hex(raw_bytes)
        lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
        s = max(1, int(start_line))
        e = max(s, min(s + MAX_READ_LINES - 1, int(end_line)))
        body = "\n".join(f"{i}: {ln}" for i, ln in enumerate(lines[s - 1 : e], start=s))
        return {
            "path": p.relative_to(self.root).as_posix(),
            "sha256": file_sha,
            "total_lines": len(lines),
            "start_line": s,
            "end_line": min(e, len(lines)),
            "content": redact_secrets(body),
        }

    def list_dir(self, *, path: str = ".") -> dict[str, Any]:
        p = self.jail.resolve_safe(path, allow_dir=True)
        if not p.is_dir():
            raise FileNotFoundError(f"Directory not found: {path}")
        items = []
        for child in sorted(p.iterdir(), key=lambda c: (not c.is_dir(), c.name.lower()))[:200]:
            if _is_blocked_segment(child.name):
                continue
            if child.is_symlink():
                continue
            items.append(
                {
                    "name": child.name,
                    "kind": "DIR" if child.is_dir() else "FILE",
                    "size": 0 if child.is_dir() else child.stat().st_size,
                }
            )
        return {"path": p.relative_to(self.root).as_posix(), "entries": items}

    def search_text(self, *, path: str = ".", query: str, max_matches: int = 50) -> dict[str, Any]:
        q = str(query or "").strip()
        if not q:
            raise ValueError("query must be non-empty")
        p = self.jail.resolve_safe(path, allow_dir=True)
        lim = max(1, min(int(max_matches), 200))
        q_low = q.lower()
        targets = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file() and not f.is_symlink()][:MAX_SEARCH_FILES]
        matches: list[dict[str, Any]] = []
        for f in targets:
            rel = f.relative_to(self.root)
            if {pt.lower() for pt in rel.parts} & {".git", "__pycache__", "node_modules", ".venv"}:
                continue
            if any(_is_blocked_segment(pt) for pt in rel.parts):
                continue
            try:
                if f.stat().st_size > MAX_FILE_BYTES:
                    continue
                txt = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for idx, ln in enumerate(txt.splitlines(), start=1):
                if q_low in ln.lower():
                    matches.append({"path": rel.as_posix(), "line": idx, "text": redact_secrets(ln[:240])})
                    if len(matches) >= lim:
                        break
            if len(matches) >= lim:
                break
        return {"query": redact_secrets(q), "count": len(matches), "matches": matches}

    def propose_patch(self, *, path: str, expected_sha256: str, new_content: str) -> dict[str, Any]:
        """Validate CAS + inbound secret airlock and stage a diff proposal (ZERO disk writes)."""
        p = self.jail.resolve_safe(path)
        if not p.is_file():
            raise FileNotFoundError(f"Target file does not exist: {path}")
        cur_bytes = p.read_bytes()
        cur_sha = sha256_hex(cur_bytes)
        if cur_sha != expected_sha256:
            raise CasConflictError(
                f"CAS conflict on {path}: expected {expected_sha256[:12]}, actual {cur_sha[:12]}",
                expected_sha256=expected_sha256,
                actual_sha256=cur_sha,
            )
        before_txt = cur_bytes.decode("utf-8", errors="replace")
        # Inbound Secret Airlock: block newly introduced secrets
        before_sec = find_secret_hashes(before_txt)
        after_sec = find_secret_hashes(new_content)
        introduced = after_sec - before_sec
        if introduced:
            kinds = sorted({k for k, _ in introduced})
            raise PathJailError("INBOUND_SECRET_BLOCKED", f"Patch introduces raw secrets ({', '.join(kinds)}); blocked by airlock")

        after_bytes = new_content.encode("utf-8")
        after_sha = sha256_hex(after_bytes)
        rel_posix = p.relative_to(self.root).as_posix()
        diff_lines = list(
            difflib.unified_diff(
                before_txt.splitlines(keepends=True),
                new_content.splitlines(keepends=True),
                fromfile=f"a/{rel_posix}",
                tofile=f"b/{rel_posix}",
                n=3,
            )
        )
        diff_txt = redact_secrets("".join(diff_lines))
        prop_id = f"prop:{secrets.token_hex(8)}"
        now = utc_ms()
        with self._lock, self._connect(write=True) as conn:
            conn.execute(
                "INSERT INTO patch_proposals (proposal_id, rel_path, before_sha256, after_sha256, new_content, unified_diff, status, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)",
                (prop_id, rel_posix, cur_sha, after_sha, new_content, diff_txt, now),
            )
        return {
            "proposal_id": prop_id,
            "path": rel_posix,
            "before_sha256": cur_sha,
            "after_sha256": after_sha,
            "unified_diff": diff_txt,
            "requires_go_token": True,
        }

    def apply_patch_cas(self, *, proposal_id: str, expected_sha256: str) -> dict[str, Any]:
        """Atomically apply a staged proposal after GO verification with SQLite pre-image checkpoint."""
        now = utc_ms()
        with self._lock:
            with self._connect() as conn:
                prop = conn.execute("SELECT * FROM patch_proposals WHERE proposal_id=?", (proposal_id,)).fetchone()
            if prop is None:
                raise KeyError(f"Unknown proposal_id: {proposal_id}")
            if prop["status"] != "PENDING":
                raise ValueError(f"Proposal {proposal_id} is not PENDING (status={prop['status']})")
            p = self.jail.resolve_safe(str(prop["rel_path"]))
            cur_bytes = p.read_bytes()
            cur_sha = sha256_hex(cur_bytes)
            if cur_sha != expected_sha256 or cur_sha != str(prop["before_sha256"]):
                raise CasConflictError(
                    f"CAS mismatch before apply on {prop['rel_path']}",
                    expected_sha256=expected_sha256,
                    actual_sha256=cur_sha,
                )
            ckpt_id = f"ckpt:{secrets.token_hex(8)}"
            before_txt = cur_bytes.decode("utf-8", errors="replace")
            with self._connect(write=True) as conn:
                conn.execute(
                    "INSERT INTO file_checkpoints (checkpoint_id, rel_path, before_sha256, after_sha256, before_content, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)",
                    (ckpt_id, str(prop["rel_path"]), cur_sha, str(prop["after_sha256"]), before_txt, now),
                )
                conn.execute("UPDATE patch_proposals SET status='APPLIED' WHERE proposal_id=?", (proposal_id,))

            tmp = p.with_name(f".{p.name}.{secrets.token_hex(4)}.tmp")
            try:
                tmp.write_bytes(str(prop["new_content"]).encode("utf-8"))
                # Re-verify target is not a symlink right before atomic replace (TOCTOU hardening)
                if p.is_symlink():
                    raise PathJailError("JAIL_SYMLINK_TOCTOU", "Target became a symlink before replace")
                p.resolve(strict=True).relative_to(self.root)
                os.replace(tmp, p)
            except Exception:
                if tmp.exists():
                    tmp.unlink(missing_ok=True)
                raise
            return {
                "applied": True,
                "path": str(prop["rel_path"]),
                "before_sha256": cur_sha,
                "after_sha256": str(prop["after_sha256"]),
                "checkpoint_id": ckpt_id,
            }

    def get_proposal(self, proposal_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT proposal_id, rel_path, before_sha256, after_sha256, unified_diff, status, created_at_ms FROM patch_proposals WHERE proposal_id=?",
                (proposal_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"Unknown proposal_id: {proposal_id}")
        return dict(row)

    def rewind_checkpoint(self, *, checkpoint_id: str, expected_current_sha256: str) -> dict[str, Any]:
        """1-click CAS-verified atomic restore from a saved SQLite pre-image checkpoint."""
        now = utc_ms()
        with self._lock:
            with self._connect() as conn:
                ck = conn.execute("SELECT * FROM file_checkpoints WHERE checkpoint_id=?", (checkpoint_id,)).fetchone()
            if ck is None:
                raise KeyError(f"Unknown checkpoint_id: {checkpoint_id}")
            p = self.jail.resolve_safe(str(ck["rel_path"]))
            cur_sha = sha256_hex(p.read_bytes())
            if cur_sha != expected_current_sha256:
                raise CasConflictError(
                    f"Rewind CAS conflict on {ck['rel_path']}: file modified since checkpoint",
                    expected_sha256=expected_current_sha256,
                    actual_sha256=cur_sha,
                )
            tmp = p.with_name(f".{p.name}.{secrets.token_hex(4)}.rewind.tmp")
            tmp.write_bytes(str(ck["before_content"]).encode("utf-8"))
            os.replace(tmp, p)
            with self._connect(write=True) as conn:
                conn.execute("UPDATE file_checkpoints SET rewound_at_ms=? WHERE checkpoint_id=?", (now, checkpoint_id))
            return {
                "rewound": True,
                "checkpoint_id": checkpoint_id,
                "path": str(ck["rel_path"]),
                "restored_sha256": str(ck["before_sha256"]),
            }
