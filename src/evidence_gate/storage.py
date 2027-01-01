"""Storage, SHA-256 artifact hashing, atomic JSON/JSONL I/O, and file leasing."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import time
import uuid
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
POLICY_VERSION = 1
STAT_CACHE_VERSION = 1
STAT_CACHE_RACY_NS = 10_000_000  # 10ms racy-mtime guard
IGNORED_NAMES = frozenset(
    {
        ".cache",
        ".evidence-gate",
        ".git",
        ".mypy_cache",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".ruff_cache",
        ".terraform",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "coverage",
        "dist",
        "node_modules",
        "target",
        "vendor",
        "venv",
    }
)


class PolicyError(RuntimeError):
    """The requested execution does not satisfy the evidence policy."""


class BusyError(RuntimeError):
    """An equivalent evidence execution is already active."""


def default_state_root() -> Path:
    raw = os.environ.get("EVIDENCE_GATE_HOME") or "~/.evidence-gate"
    return Path(raw).expanduser()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_utc(value: str) -> float:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def json_digest(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return sha256_bytes(encoded)


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def make_private(path: Path) -> None:
    try:
        path.chmod(0o600)
    except OSError:
        pass


def append_jsonl(path: Path, value: dict[str, Any]) -> None:
    ensure_private_dir(path.parent)
    payload = (
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")
    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
    descriptor = os.open(path, flags, 0o600)
    try:
        os.write(descriptor, payload)
    finally:
        os.close(descriptor)
    make_private(path)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                value = json.loads(line)
            except (json.JSONDecodeError, TypeError):
                continue
            if isinstance(value, dict):
                records.append(value)
    return records


def write_json_atomic(path: Path, value: dict[str, Any], *, compact: bool = False) -> None:
    ensure_private_dir(path.parent)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        if compact:
            body = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        else:
            body = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        temporary.write_text(body, encoding="utf-8")
        make_private(temporary)
        for attempt in range(8):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt == 7:
                    raise
                time.sleep(min(0.005 * (2**attempt), 0.05))
        make_private(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def _sha256_file(path: Path) -> str:
    file_hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            file_hasher.update(chunk)
    return file_hasher.hexdigest()


def _load_stat_cache(path: Path) -> tuple[int, dict[str, dict[str, list[Any]]]]:
    raw = read_json(path)
    if not raw or raw.get("schema_version") != STAT_CACHE_VERSION:
        return 0, {}
    written_ns = raw.get("written_ns")
    roots = raw.get("roots")
    if not isinstance(written_ns, int) or not isinstance(roots, dict):
        return 0, {}
    clean_roots: dict[str, dict[str, list[Any]]] = {}
    for root_key, entries in roots.items():
        if isinstance(root_key, str) and isinstance(entries, dict):
            clean_roots[root_key] = entries
    return written_ns, clean_roots


def _update_hash_symlink(hasher: Any, path: Path, label: str) -> None:
    hasher.update(b"FILE\0")
    hasher.update(label.encode("utf-8", errors="surrogateescape"))
    hasher.update(b"\0SYMLINK\0")
    hasher.update(os.readlink(path).encode("utf-8", errors="surrogateescape"))


def _update_hash_regular_file(
    hasher: Any,
    path: Path,
    label: str,
    stat_res: os.stat_result,
    old_entries: dict[str, list[Any]],
    new_entries: dict[str, list[Any]],
    written_ns: int,
) -> bool:
    """Hash one regular file using mtime+size stat cache; returns True if re-hashed."""
    mtime_ns = stat_res.st_mtime_ns
    size = stat_res.st_size
    cached = old_entries.get(label)
    rehashed = False
    if (
        isinstance(cached, list)
        and len(cached) == 3
        and cached[0] == mtime_ns
        and cached[1] == size
        and isinstance(cached[2], str)
        and len(cached[2]) == 64
        and written_ns > 0
        and mtime_ns < written_ns - STAT_CACHE_RACY_NS
    ):
        file_sha = cached[2]
    else:
        file_sha = _sha256_file(path)
        rehashed = True
    new_entries[label] = [mtime_ns, size, file_sha]
    hasher.update(b"FILE\0")
    hasher.update(label.encode("utf-8", errors="surrogateescape"))
    hasher.update(b"\0")
    hasher.update(str(size).encode("ascii"))
    hasher.update(b"\0")
    hasher.update(file_sha.encode("ascii"))
    return rehashed


def update_hash_from_file(hasher: Any, path: Path, label: str) -> None:
    if path.is_symlink():
        _update_hash_symlink(hasher, path, label)
        return
    stat_res = path.stat()
    file_sha = _sha256_file(path)
    hasher.update(b"FILE\0")
    hasher.update(label.encode("utf-8", errors="surrogateescape"))
    hasher.update(b"\0")
    hasher.update(str(stat_res.st_size).encode("ascii"))
    hasher.update(b"\0")
    hasher.update(file_sha.encode("ascii"))


def hash_artifacts(
    raw_paths: Iterable[str],
    exclude_paths: Iterable[Path] = (),
    stat_cache_path: Path | None = None,
) -> tuple[str, int]:
    """Compute a deterministic, symlink-safe SHA-256 digest over files and directories.

    Uses a persistent mtime_ns + size SHA-256 stat cache (`stat_cache.json`) to avoid
    re-reading unchanged file bytes on warm monorepo hits while re-hashing any file
    whose size, mtime_ns, or racy-window (<=10ms from cache write) could have changed.
    """
    cache_file = (
        stat_cache_path.expanduser().absolute()
        if stat_cache_path is not None
        else (default_state_root() / "stat_cache.json").expanduser().absolute()
    )
    written_ns, cache_roots = _load_stat_cache(cache_file)
    cache_dirty = False

    hasher = hashlib.sha256()
    file_count = 0
    excluded = {
        os.path.normpath(str(Path(path).expanduser().absolute()))
        for path in exclude_paths
    }
    excluded.add(os.path.normpath(str(cache_file)))

    normalized_roots = sorted(
        {os.path.normpath(str(Path(raw).expanduser().absolute())) for raw in raw_paths}
    )
    for norm_root in normalized_roots:
        root = Path(norm_root)
        if not root.exists() and not root.is_symlink():
            raise PolicyError(f"artifact does not exist: {root}")
        hasher.update(b"ROOT\0")
        hasher.update(str(root).encode("utf-8", errors="surrogateescape"))
        hasher.update(b"\0")

        old_entries = cache_roots.get(norm_root, {})
        new_entries: dict[str, list[Any]] = {}

        if root.is_symlink():
            _update_hash_symlink(hasher, root, root.name)
            file_count += 1
        elif root.is_file():
            if _update_hash_regular_file(
                hasher, root, root.name, root.lstat(), old_entries, new_entries, written_ns
            ):
                cache_dirty = True
            file_count += 1
        else:
            stack: list[tuple[str, str]] = [(norm_root, "")]
            while stack:
                cur_dir, rel_prefix = stack.pop()
                with os.scandir(cur_dir) as it:
                    entries = sorted(it, key=lambda e: e.name)
                subdirs: list[tuple[str, str]] = []
                dir_symlinks: list[tuple[Path, str]] = []
                files: list[tuple[os.DirEntry[str], str]] = []
                for entry in entries:
                    name = entry.name
                    if name in IGNORED_NAMES:
                        continue
                    norm_cand = os.path.normpath(entry.path)
                    if norm_cand in excluded:
                        continue
                    rel_path = f"{rel_prefix}/{name}" if rel_prefix else name
                    if entry.is_symlink():
                        if entry.is_dir(follow_symlinks=True):
                            dir_symlinks.append((Path(entry.path), rel_path))
                        else:
                            files.append((entry, rel_path))
                    elif entry.is_dir(follow_symlinks=False):
                        subdirs.append((entry.path, rel_path))
                    else:
                        files.append((entry, rel_path))
                for sym_path, rel_path in dir_symlinks:
                    _update_hash_symlink(hasher, sym_path, rel_path)
                    file_count += 1
                for file_entry, rel_path in files:
                    cand_path = Path(file_entry.path)
                    if file_entry.is_symlink():
                        _update_hash_symlink(hasher, cand_path, rel_path)
                    else:
                        if _update_hash_regular_file(
                            hasher,
                            cand_path,
                            rel_path,
                            file_entry.stat(follow_symlinks=False),
                            old_entries,
                            new_entries,
                            written_ns,
                        ):
                            cache_dirty = True
                    file_count += 1
                for sub_dir, sub_rel in reversed(subdirs):
                    stack.append((sub_dir, sub_rel))

        if new_entries != old_entries:
            cache_dirty = True
        cache_roots[norm_root] = new_entries

    if cache_dirty:
        try:
            write_json_atomic(
                cache_file,
                {
                    "schema_version": STAT_CACHE_VERSION,
                    "written_ns": time.time_ns(),
                    "roots": cache_roots,
                },
                compact=True,
            )
        except OSError:
            pass

    return hasher.hexdigest(), file_count


def environment_fingerprint(cwd: Path) -> tuple[str, dict[str, str]]:
    """Hash host OS, architecture, Python minor version, and working directory."""
    value = {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": f"{sys.version_info.major}.{sys.version_info.minor}",
        "cwd": os.path.normpath(str(cwd.absolute())),
    }
    return json_digest(value), value


class FileLease:
    """Exclusive O_CREAT|O_EXCL file lock with stale-lock reclamation."""

    def __init__(self, path: Path, stale_seconds: int) -> None:
        self.path = path
        self.stale_seconds = stale_seconds
        self.acquired = False

    def __enter__(self) -> FileLease:
        ensure_private_dir(self.path.parent)
        if self.path.exists():
            try:
                age = time.time() - self.path.stat().st_mtime
                if age > self.stale_seconds:
                    self.path.unlink()
            except OSError:
                pass
        try:
            descriptor = os.open(
                self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
            )
        except FileExistsError as exc:
            raise BusyError(
                f"equivalent evidence execution is active: {self.path}"
            ) from exc
        try:
            os.write(
                descriptor,
                json.dumps({"pid": os.getpid(), "started_utc": utc_now()}).encode(
                    "utf-8"
                ),
            )
        finally:
            os.close(descriptor)
        make_private(self.path)
        self.acquired = True
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if self.acquired:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
