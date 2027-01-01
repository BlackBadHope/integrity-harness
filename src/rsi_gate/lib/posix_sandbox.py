"""Hermetic cross-OS Linux namespace sandbox & pinned mirror utilities.

Zero writes to production hosts. Zero fake fcntl.py shims.
"""
from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import pathlib
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import unicodedata
import uuid
from contextlib import contextmanager
from typing import Any, Iterator

from .redact import SecretLeakResidualError, is_secret_path, redact_text

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX host fallback
    msvcrt = None  # type: ignore[assignment]

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows host
    _fcntl = None  # type: ignore[assignment]

EXPECTED_SCHEMA = "integrity.sandbox.release/v2"
APP_PREFIX = "services/app/"

MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_REGULAR_FILES = 1000
MAX_TAR_MEMBERS = 1500
MAX_PAX_HEADER_BYTES = 64 * 1024

CANONICAL_MODULES = (
    "app.core.service",
    "app.core.repository",
    "app.core.sqlite_repository",
)

EXPECTED_PY_VER = "3.14.4"
EXPECTED_CRYPTO_VER = "46.0.5"
EXPECTED_OPENSSL_VER = "OpenSSL 3.5.5 27 Jan 2026"
EXPECTED_TZ_NAMES = ("UTC", "GMT")
EXPECTED_LC_ALL = "C.UTF-8"
DEFAULT_UID_MIN = 60000
DEFAULT_UID_MAX = 60063
DEFAULT_KEEP_PRIORS = 3

REQUIRED_SANDBOX_FLAGS = (
    "net_isolated",
    "drvfs_masked",
    "interop_masked",
    "mount_ro",
    "run_tmp_var_shm_capped",
    "fd_closed",
    "rlimits_applied",
    "two_process_verifier",
)

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_RESERVED_NTFS_STEMS = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    *(f"COM{i}" for i in range(10)),
    *(f"LPT{i}" for i in range(10)),
})
_INVALID_NTFS_CHARS = frozenset(':<>\"|?*')
_DISTRO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_MINIMAL_WIN_ENV_KEYS = ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "USERPROFILE", "LOCALAPPDATA")
_SNAPSHOT_PID_RE = re.compile(r"^(\d+)-")
DEFAULT_SNAPSHOT_MAX_AGE_S = 180.0
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SHADOW_DISALLOWED = frozenset({"cryptography", "sitecustomize", "usercustomize", "fcntl"})
_POSIX_ONLY_STDLIB_RE = re.compile(
    r"ModuleNotFoundError:\s*No module named '(fcntl|pwd|grp|termios|resource|posix|syslog|pty|tty)'"
)
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class MirrorError(RuntimeError):
    """Fail-closed error for mirror validation, cache safety, or Linux namespace sandbox failures."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def check_not_reparse(path: pathlib.Path) -> None:
    """Reject symlinks, NTFS junctions, and reparse points on existing path."""
    if not path.exists() and not path.is_symlink():
        return
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise MirrorError(f"reparse_or_symlink_rejected:{path}")
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        raise MirrorError(f"reparse_point_rejected:{path}")
    is_junc = getattr(os.path, "isjunction", None)
    if callable(is_junc):
        try:
            if is_junc(path):
                raise MirrorError(f"junction_rejected:{path}")
        except OSError:
            raise MirrorError(f"reparse_stat_failed:{path}")


def validate_cache_root(root: pathlib.Path) -> pathlib.Path:
    if not root.is_absolute():
        raise MirrorError(f"cache_root_not_absolute:{root}")
    cur = root
    checked: list[pathlib.Path] = []
    while True:
        checked.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for p in reversed(checked):
        check_not_reparse(p)
    root.mkdir(parents=True, exist_ok=True)
    check_not_reparse(root)
    return root


def _check_ntfs_chars(val: str, raw_path: str) -> None:
    if "\x00" in val or "\\" in val:
        raise MirrorError(f"ntfs_invalid_char:{raw_path!r}")
    for ch in val:
        if ord(ch) < 0x20 or ch in _INVALID_NTFS_CHARS:
            raise MirrorError(f"ntfs_invalid_char:{raw_path!r}")


def validate_ntfs_relpath(raw_path: str) -> str:
    """Validate POSIX relpath strictly BEFORE normpath against traversal and NTFS/NFKC hazards."""
    if not raw_path or "\x00" in raw_path:
        raise MirrorError(f"invalid_path_empty_or_nul:{raw_path!r}")
    if "\\" in raw_path:
        raise MirrorError(f"backslash_in_tar_path:{raw_path!r}")
    if raw_path.startswith("/") or re.match(r"^[A-Za-z]:", raw_path):
        raise MirrorError(f"absolute_path_rejected:{raw_path!r}")
    nfkc_full = unicodedata.normalize("NFKC", raw_path)
    if nfkc_full.startswith("/") or re.match(r"^[A-Za-z]:", nfkc_full):
        raise MirrorError(f"absolute_path_rejected:{raw_path!r}")
    _check_ntfs_chars(raw_path, raw_path)
    _check_ntfs_chars(nfkc_full, raw_path)
    raw_parts = raw_path.split("/")
    for seg in raw_parts:
        if not seg or seg in (".", ".."):
            raise MirrorError(f"traversal_or_empty_segment_rejected:{raw_path!r}")
    norm = posixpath.normpath(raw_path)
    if norm in ("", ".") or norm.startswith("/") or norm.startswith("../") or norm == "..":
        raise MirrorError(f"traversal_path_rejected:{raw_path!r}")
    for seg in norm.split("/"):
        if not seg or seg in (".", ".."):
            raise MirrorError(f"bad_path_segment:{raw_path!r}")
        if seg.endswith(".") or seg.endswith(" "):
            raise MirrorError(f"ntfs_trailing_dot_or_space:{raw_path!r}")
        nfkc_seg = unicodedata.normalize("NFKC", seg)
        if "/" in nfkc_seg:
            raise MirrorError(f"ntfs_nfkc_slash_rejected:{raw_path!r}")
        if nfkc_seg.endswith(".") or nfkc_seg.endswith(" "):
            raise MirrorError(f"ntfs_trailing_dot_or_space:{raw_path!r}")
        if "." in seg:
            raw_head = seg.split(".", 1)[0]
            if raw_head and raw_head[-1] in (" ", "."):
                raise MirrorError(f"ntfs_dot_or_space_before_ext:{raw_path!r}")
        if "." in nfkc_seg:
            head = nfkc_seg.split(".", 1)[0]
            if head and head[-1] in (" ", "."):
                raise MirrorError(f"ntfs_dot_or_space_before_ext:{raw_path!r}")
        stem = nfkc_seg.split(".", 1)[0].rstrip(" .").upper()
        if stem in _RESERVED_NTFS_STEMS:
            raise MirrorError(f"ntfs_reserved_name:{raw_path!r}")
    return norm


def assert_no_shadowing(stage_parent: pathlib.Path) -> None:
    """Reject root entries shadowing stdlib, cryptography, sitecustomize, usercustomize, fcntl, or *.pth."""
    stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
    forbidden = stdlib_names | _SHADOW_DISALLOWED
    for entry in stage_parent.iterdir():
        name = entry.name
        if name.endswith(".pth"):
            raise MirrorError(f"pth_file_rejected:{name}")
        stem = name[:-3] if name.endswith(".py") else name
        if stem in forbidden:
            raise MirrorError(f"shadow_module_rejected:{name}")


def compute_stage_tree_sha256(entries: list[tuple[str, int, str]]) -> str:
    h = hashlib.sha256()
    for relpath, size, digest in sorted(entries, key=lambda x: x[0]):
        h.update(f"{relpath}\0{size}\0{digest}\n".encode("utf-8"))
    return h.hexdigest()


def compute_delta_tree_sha256(
    deltas: list[tuple[str, str, int, str]],
    base_relpaths: set[str] | None = None,
) -> str:
    """Compute canonical delta_tree_sha256 over sorted (op, relpath, bytes, sha256)."""
    seen: set[str] = set()
    validated: list[tuple[str, str, int, str]] = []
    for op, raw_rel, size, digest in deltas:
        if op not in ("ADD", "MOD", "DEL"):
            raise MirrorError(f"invalid_delta_op:{op!r}")
        rel = validate_ntfs_relpath(raw_rel)
        if rel in seen:
            raise MirrorError(f"duplicate_delta_path:{rel}")
        seen.add(rel)
        if type(size) is not int or size < 0:
            raise MirrorError(f"invalid_delta_size:{rel}:{size!r}")
        if op == "DEL":
            if size != 0 or digest != "":
                raise MirrorError(f"del_entry_must_be_zero_empty:{rel}")
            if base_relpaths is not None and rel not in base_relpaths:
                raise MirrorError(f"del_entry_missing_in_base:{rel}")
        else:
            if not _SHA256_RE.match(digest):
                raise MirrorError(f"invalid_delta_sha256:{rel}:{digest!r}")
        validated.append((op, rel, size, digest))
    h = hashlib.sha256()
    for op, rel, size, digest in sorted(validated, key=lambda x: (x[1], x[0])):
        h.update(f"{op}\0{rel}\0{size}\0{digest}\n".encode("utf-8"))
    return h.hexdigest()


class ExclusiveFileLock:
    """Crash-safe exclusive OS file lock (msvcrt.locking on Windows, flock on POSIX)."""

    def __init__(self, lock_path: pathlib.Path, timeout_s: float = 15.0) -> None:
        self._path = lock_path
        self._timeout_s = timeout_s
        self._fh: Any = None

    def __enter__(self) -> ExclusiveFileLock:
        check_not_reparse(self._path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self._path, "a+b")
        fh.seek(0)
        if fh.seek(0, os.SEEK_END) == 0:
            fh.write(b"L")
            fh.flush()
        fh.seek(0)
        deadline = time.monotonic() + self._timeout_s
        while True:
            try:
                if msvcrt is not None:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                elif _fcntl is not None:
                    _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                else:
                    raise MirrorError("no_os_file_lock_available")
                self._fh = fh
                return self
            except OSError:
                if time.monotonic() >= deadline:
                    fh.close()
                    raise MirrorError(f"lock_timeout:{self._path}")
                time.sleep(0.05)

    def __exit__(self, *_: object) -> None:
        fh = self._fh
        self._fh = None
        if fh is not None:
            try:
                if msvcrt is not None:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                elif _fcntl is not None:
                    _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
            finally:
                fh.close()


def atomic_replace_dir(staging: pathlib.Path, final: pathlib.Path) -> bool:
    """Rename staging -> final atomically with WinError 5/32 retries."""
    last_err: OSError | None = None
    for attempt in range(8):
        if final.exists():
            return False
        try:
            os.rename(staging, final)
            return True
        except FileExistsError:
            return False
        except OSError as exc:
            last_err = exc
            winerr = getattr(exc, "winerror", None)
            if winerr in (5, 32) and attempt < 7:
                time.sleep(0.05 * (attempt + 1))
                continue
            raise
    if last_err is not None:
        raise last_err
    return False


def parse_and_verify_manifest(raw: bytes, expected_sha256: str) -> dict[str, Any]:
    if not _SHA256_RE.match(expected_sha256):
        raise MirrorError(f"bad_expected_sha256:{expected_sha256!r}")
    actual = sha256_bytes(raw)
    if actual != expected_sha256:
        raise MirrorError(f"manifest_sha256_mismatch:expected={expected_sha256}:actual={actual}")
    manifest = json.loads(raw.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise MirrorError("manifest_not_dict")
    schema = manifest.get("schema")
    if schema != EXPECTED_SCHEMA:
        raise MirrorError(f"unsupported_manifest_schema:{schema!r}")
    sources = manifest.get("sources")
    if not isinstance(sources, list):
        raise MirrorError("manifest_sources_not_list")
    return manifest


def extract_tar_stream_to_staging(
    stream: io.BufferedReader | io.BytesIO,
    staging_dir: pathlib.Path,
    expected_app_map: dict[str, tuple[int, str]],
    expected_manifest_sha256: str,
) -> tuple[list[tuple[str, int, str]], bytes]:
    """Streaming tarfile mode='r|' extractor with strict Pillar 1 security checks."""
    seen_casefold: set[str] = set()
    seen_dirs_cf: set[str] = set()
    seen_files_cf: set[str] = set()
    extracted_app: dict[str, tuple[int, str]] = {}
    manifest_raw: bytes | None = None
    total_bytes = 0
    regular_count = 0
    member_count = 0

    with tarfile.open(fileobj=stream, mode="r|") as tf:
        for member in tf:
            member_count += 1
            if member_count > MAX_TAR_MEMBERS:
                raise MirrorError(f"tar_member_cap_exceeded:{member_count}")
            pax = member.pax_headers or {}
            if pax:
                pax_bytes = sum(len(str(k).encode("utf-8")) + len(str(v).encode("utf-8")) for k, v in pax.items())
                if pax_bytes > MAX_PAX_HEADER_BYTES:
                    raise MirrorError(f"tar_pax_header_cap_exceeded:{pax_bytes}")
            if member.issparse():
                raise MirrorError(f"tar_sparse_rejected:{member.name}")
            if member.issym() or member.islnk() or member.isfifo() or member.isdev():
                raise MirrorError(f"tar_non_regular_rejected:{member.name}:type={member.type!r}")
            raw_name = member.name
            if raw_name.startswith("./"):
                raw_name = raw_name[2:]
            if member.isdir():
                d_rel = validate_ntfs_relpath(raw_name[:-1] if raw_name.endswith("/") else raw_name)
                d_cf = unicodedata.normalize("NFKC", d_rel).casefold()
                if d_cf in seen_files_cf:
                    raise MirrorError(f"tar_file_dir_collision:{d_rel}")
                d_parts = d_cf.split("/")
                for idx_p in range(1, len(d_parts)):
                    anc = "/".join(d_parts[:idx_p])
                    if anc in seen_files_cf:
                        raise MirrorError(f"tar_file_dir_collision:{d_rel}")
                    seen_dirs_cf.add(anc)
                seen_dirs_cf.add(d_cf)
                continue
            if not member.isreg():
                raise MirrorError(f"tar_unsupported_type:{member.name}:type={member.type!r}")

            rel = validate_ntfs_relpath(raw_name)
            if is_secret_path(rel):
                raise MirrorError(f"tar_secret_path_rejected:{rel}")
            if rel != "RELEASE_MANIFEST.json" and not rel.startswith(APP_PREFIX):
                raise MirrorError(f"tar_unexpected_prefix:{rel}")
            cf = unicodedata.normalize("NFKC", rel).casefold()
            if cf in seen_casefold or cf in seen_dirs_cf:
                raise MirrorError(f"tar_duplicate_or_case_collision:{rel}")
            f_parts = cf.split("/")
            for idx_p in range(1, len(f_parts)):
                anc = "/".join(f_parts[:idx_p])
                if anc in seen_files_cf:
                    raise MirrorError(f"tar_file_dir_collision:{rel}")
                seen_dirs_cf.add(anc)
            seen_casefold.add(cf)
            seen_files_cf.add(cf)

            if member.size < 0 or member.size > MAX_FILE_BYTES:
                raise MirrorError(f"tar_file_cap_exceeded:{rel}:size={member.size}")
            regular_count += 1
            if regular_count > MAX_REGULAR_FILES:
                raise MirrorError(f"tar_regular_file_cap_exceeded:{regular_count}")
            total_bytes += member.size
            if total_bytes > MAX_TOTAL_BYTES:
                raise MirrorError(f"tar_total_cap_exceeded:{total_bytes}")

            extracted_fh = tf.extractfile(member)
            if extracted_fh is None:
                raise MirrorError(f"tar_extract_none:{rel}")
            data = extracted_fh.read(MAX_FILE_BYTES + 1)
            if len(data) != member.size:
                raise MirrorError(f"tar_short_or_overflow_read:{rel}")

            digest = sha256_bytes(data)
            if rel == "RELEASE_MANIFEST.json":
                if digest != expected_manifest_sha256:
                    raise MirrorError(f"manifest_sha256_mismatch:actual={digest}")
                manifest_raw = data
                dest = staging_dir / "RELEASE_MANIFEST.json"
            else:
                if rel not in expected_app_map:
                    raise MirrorError(f"unexpected_app_file:{rel}")
                exp_size, exp_sha = expected_app_map[rel]
                if len(data) != exp_size or digest != exp_sha:
                    raise MirrorError(f"app_file_hash_mismatch:{rel}:size={len(data)}/{exp_size}")
                app_rel = rel[len("services/"):]
                extracted_app[rel] = (len(data), digest)
                dest = staging_dir / pathlib.Path(*app_rel.split("/"))

            dest.parent.mkdir(parents=True, exist_ok=True)
            check_not_reparse(dest.parent)
            with dest.open("wb") as out:
                out.write(data)

    if manifest_raw is None:
        raise MirrorError("tar_missing_release_manifest")
    missing = set(expected_app_map) - set(extracted_app)
    if missing:
        raise MirrorError(f"tar_missing_app_files:{len(missing)}:{sorted(missing)[:5]}")

    assert_no_shadowing(staging_dir)
    tree_entries = [
        (rel[len("services/"):], sz, sha)
        for rel, (sz, sha) in extracted_app.items()
    ]
    return tree_entries, manifest_raw


def verify_cached_release(cache_dir: pathlib.Path, expected_manifest_sha256: str, need_app_tree: bool = True) -> dict[str, Any]:
    check_not_reparse(cache_dir)
    manifest_path = cache_dir / "RELEASE_MANIFEST.json"
    if not manifest_path.is_file():
        raise MirrorError(f"cached_manifest_missing:{cache_dir}")
    check_not_reparse(manifest_path)
    raw = manifest_path.read_bytes()
    manifest = parse_and_verify_manifest(raw, expected_manifest_sha256)
    result: dict[str, Any] = {
        "cache_dir": str(cache_dir),
        "manifest_sha256": expected_manifest_sha256,
        "manifest_bytes": len(raw),
        "schema": manifest["schema"],
    }
    if not need_app_tree:
        return result

    app_entries = [
        e for e in manifest["sources"]
        if isinstance(e, dict) and str(e.get("path", "")).replace("\\", "/").startswith(APP_PREFIX)
    ]
    expected_map: dict[str, tuple[int, str]] = {}
    for e in app_entries:
        rel = validate_ntfs_relpath(str(e["path"]))
        expected_map[rel] = (int(e["bytes"]), str(e["sha256"]))

    assert_no_shadowing(cache_dir)
    tree_entries: list[tuple[str, int, str]] = []
    actual_relpaths: set[str] = set()
    app_root = cache_dir / "app"
    if not app_root.is_dir():
        raise MirrorError(f"cached_app_missing:{app_root}")
    for root_s, dirs, files in os.walk(app_root):
        root_p = pathlib.Path(root_s)
        check_not_reparse(root_p)
        for d in dirs:
            check_not_reparse(root_p / d)
        for fn in files:
            fp = root_p / fn
            check_not_reparse(fp)
            rel_under_cache = fp.relative_to(cache_dir).as_posix()
            full_rel = f"services/{rel_under_cache}"
            actual_relpaths.add(full_rel)
            if full_rel not in expected_map:
                raise MirrorError(f"cached_extra_file:{full_rel}")
            exp_sz, exp_sha = expected_map[full_rel]
            sz = fp.stat().st_size
            sha = sha256_file(fp)
            if sz != exp_sz or sha != exp_sha:
                raise MirrorError(f"cached_file_corrupt:{full_rel}")
            tree_entries.append((rel_under_cache, sz, sha))

    missing = set(expected_map) - actual_relpaths
    if missing:
        raise MirrorError(f"cached_missing_files:{len(missing)}:{sorted(missing)[:5]}")

    result["app_file_count"] = len(tree_entries)
    result["app_py_count"] = sum(1 for r, _, _ in tree_entries if r.endswith(".py"))
    result["app_non_py_count"] = sum(1 for r, _, _ in tree_entries if not r.endswith(".py"))
    result["stage_tree_sha256"] = compute_stage_tree_sha256(tree_entries)
    result["tree_entries"] = tree_entries
    return result


@contextmanager
def shared_lock_read(lock_path: pathlib.Path, *, timeout_s: float = 10.0) -> Iterator[None]:
    """Shared reader lock using LockFileEx(exclusive=False) on Windows and LOCK_SH on POSIX."""
    check_not_reparse(lock_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        parent_dir = str(pathlib.Path(__file__).resolve().parent.parent)
        if parent_dir not in sys.path:
            sys.path.insert(0, parent_dir)
        from win_file_lock import win_file_lock

        with win_file_lock(lock_path, timeout_s=timeout_s, exclusive=False, create_parents=True):
            yield
        return
    if _fcntl is None:
        raise MirrorError("no_os_file_lock_available")
    try:
        fh = open(lock_path, "rb")
    except FileNotFoundError:
        fh = open(lock_path, "ab")
    deadline = time.monotonic() + float(timeout_s)
    try:
        while True:
            try:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_SH | _fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                    raise MirrorError(f"shared_lock_failed:{lock_path}:errno={exc.errno}") from exc
                if time.monotonic() >= deadline:
                    raise MirrorError(f"shared_lock_timeout:{lock_path}")
                time.sleep(0.025)
        yield
    finally:
        try:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
        finally:
            fh.close()


def _onexc_clear_readonly(func: Any, path: str, exc: BaseException) -> None:
    if isinstance(exc, PermissionError):
        try:
            os.chmod(path, stat.S_IWUSR | stat.S_IRUSR | (stat.S_IXUSR if os.path.isdir(path) else 0))
            func(path)
            return
        except OSError:
            pass
    raise exc


def rmtree_readonly_safe(path: pathlib.Path) -> bool:
    """Remove a directory tree clearing read-only bits (0o444); return False if deferred due to busy handle."""
    if not path.exists():
        return True
    try:
        shutil.rmtree(path, onexc=_onexc_clear_readonly)
        return True
    except (PermissionError, OSError):
        return False


def _rename_to_trash_and_remove(victim: pathlib.Path, trash_parent: pathlib.Path) -> bool:
    """Atomically rename victim to .trash-* before rmtree so active WinError 32 readers defer safely."""
    trash_name = f".trash-{victim.name}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    trash_path = trash_parent / trash_name
    try:
        os.rename(victim, trash_path)
    except (PermissionError, OSError):
        return False
    rmtree_readonly_safe(trash_path)
    return True


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED => alive
        try:
            code = wintypes.DWORD(0)
            if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return int(code.value) == STILL_ACTIVE
        finally:
            k32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def sweep_stale_probe_snapshots(
    cache_root: pathlib.Path,
    *,
    max_age_s: float = DEFAULT_SNAPSHOT_MAX_AGE_S,
) -> list[str]:
    """Sweep .probe-snapshots/* where PID is dead or live-PID age exceeds max_age_s (default 180s)."""
    snap_root = cache_root / ".probe-snapshots"
    if not snap_root.is_dir():
        return []
    check_not_reparse(snap_root)
    swept: list[str] = []
    now = time.time()
    for entry in list(snap_root.iterdir()):
        if not entry.is_dir() or entry.name.startswith(".trash-"):
            continue
        check_not_reparse(entry)
        try:
            age_s = now - entry.stat().st_mtime
        except OSError:
            continue
        m = _SNAPSHOT_PID_RE.match(entry.name)
        pid_dead = bool(m and not _is_pid_alive(int(m.group(1))))
        if pid_dead or age_s > max_age_s:
            if _rename_to_trash_and_remove(entry, snap_root):
                swept.append(entry.name)
    for leftover in list(snap_root.iterdir()):
        if leftover.is_dir() and leftover.name.startswith(".trash-"):
            check_not_reparse(leftover)
            rmtree_readonly_safe(leftover)
    return swept


def gc_mirror_cache(cache_root: pathlib.Path, active_sha256: str, keep_priors: int = DEFAULT_KEEP_PRIORS) -> list[str]:
    """Lock-protected GC keeping active release + N most recent prior 64-hex release dirs."""
    validate_cache_root(cache_root)
    removed: list[str] = []
    with ExclusiveFileLock(cache_root / ".mirror.lock"):
        candidates: list[tuple[float, pathlib.Path]] = []
        for entry in list(cache_root.iterdir()):
            if not entry.is_dir():
                continue
            if entry.name.startswith(".trash-"):
                check_not_reparse(entry)
                rmtree_readonly_safe(entry)
                continue
            if not _SHA256_RE.match(entry.name):
                continue
            if entry.name == active_sha256:
                continue
            check_not_reparse(entry)
            candidates.append((entry.stat().st_mtime, entry))
        candidates.sort(key=lambda item: item[0], reverse=True)
        for _, victim in candidates[max(0, keep_priors):]:
            if _rename_to_trash_and_remove(victim, cache_root):
                removed.append(victim.name)
        sweep_stale_probe_snapshots(cache_root, max_age_s=DEFAULT_SNAPSHOT_MAX_AGE_S)
    return removed


def _scrubbed_wsl_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k.upper() in _MINIMAL_WIN_ENV_KEYS:
            env[k] = v
    env["WSLENV"] = ""
    env["WSL_UTF8"] = "1"
    return env


def _decode_wsl_output(raw: bytes, *, host_list: bool = False) -> str:
    """Known-source & density-gated Cyrillic-safe UTF-16LE/BOM/UTF-8 decoder (never corrupts stray NUL UTF-8)."""
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace").lstrip("\ufeff")
    if len(raw) >= 2 and len(raw) % 2 == 0:
        odd = raw[1::2]
        hits = sum(1 for b in odd if b in (0x00, 0x04))
        if host_list:
            if hits * 4 >= len(odd) * 3:
                return raw.decode("utf-16-le", errors="replace")
            return raw.decode("utf-8", errors="replace")
        if hits * 4 >= len(odd) * 3:
            return raw.decode("utf-16-le", errors="replace")
        try:
            return raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            if hits * 2 > len(odd):
                return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _kill_proc_tree_and_drain(
    proc: subprocess.Popen[bytes],
    *,
    drain_timeout_s: float = 5.0,
    drain_pipes: bool = True,
) -> tuple[bytes, bytes]:
    if os.name == "nt":
        try:
            tk = subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                creationflags=_NO_WINDOW,
            )
            if tk.returncode != 0:
                try:
                    proc.kill()
                except OSError:
                    pass
        except Exception:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            proc.kill()
        except OSError:
            pass
    if not drain_pipes:
        try:
            proc.wait(timeout=drain_timeout_s)
        except (subprocess.TimeoutExpired, OSError):
            pass
        return b"", b""
    try:
        out_b, err_b = proc.communicate(timeout=drain_timeout_s)
        return out_b or b"", err_b or b""
    except (subprocess.TimeoutExpired, OSError):
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        return b"", b""


def _redact_and_truncate(raw_text: str, limit: int = 400) -> str:
    try:
        red, _ = redact_text(raw_text)
    except SecretLeakResidualError:
        return "[REDACTION_RESIDUAL_BLOCKED]"
    return red[:limit]


def _list_wsl_distros(timeout_s: float = 10.0) -> list[str]:
    proc = subprocess.Popen(
        ["wsl.exe", "-l", "-q"],
        shell=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_scrubbed_wsl_env(),
        creationflags=_NO_WINDOW,
    )
    try:
        out_b, _ = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_proc_tree_and_drain(proc, drain_timeout_s=5.0)
        raise MirrorError("wsl_fallback_failed:list_timeout")
    if proc.returncode != 0:
        raise MirrorError(f"wsl_fallback_failed:list_rc_{proc.returncode}")
    decoded = _decode_wsl_output(out_b or b"", host_list=True)
    return [
        d.strip()
        for d in decoded.replace("\ufeff", "").splitlines()
        if d.strip() and "docker" not in d.lower()
    ]


def select_wsl_distro() -> str:
    env_override = os.environ.get("RSI_WSL_DISTRO", "").strip()
    if env_override and (".." in env_override or not _DISTRO_NAME_RE.match(env_override)):
        raise MirrorError(f"wsl_fallback_failed:bad_distro_override:{env_override!r}")
    if shutil.which("wsl.exe") is None:
        raise MirrorError("wsl_fallback_failed:wsl_not_installed")
    distros = _list_wsl_distros(timeout_s=10.0)
    if env_override:
        if env_override not in distros:
            raise MirrorError(f"wsl_fallback_failed:distro_not_in_allowlist:{env_override!r}")
        return env_override
    if len(distros) != 1:
        raise MirrorError(f"wsl_fallback_failed:expected_1_non_docker_distro:got={distros}")
    return distros[0]


def win_to_wsl_path(win_path: pathlib.Path | str) -> str:
    p = str(pathlib.Path(win_path).resolve()) if isinstance(win_path, pathlib.Path) else str(pathlib.Path(win_path).resolve())
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        drive = p[0].lower()
        rest = p[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    raise MirrorError(f"wsl_fallback_failed:cannot_convert_path:{p}")


# Unprivileged inner child executed inside isolated mount/pid/ipc/net/user-uid sandbox.
_CHILD_CODE = r"""
import contextlib, ctypes, errno, importlib, importlib.util, io, json, os, pathlib, resource, socket, ssl, sys, types, time, cryptography

# Close inherited FDs >= 3 via close_range(3, ~0U, 0) syscall 436 (fallback RLIMIT_NOFILE)
libc = ctypes.CDLL("libc.so.6", use_errno=True)
fd_closed = False
rc_cr = libc.syscall(436, ctypes.c_uint(3), ctypes.c_uint(0xFFFFFFFF), ctypes.c_uint(0))
if rc_cr == 0:
    fd_closed = True
else:
    _, hard_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
    cap = min(hard_nofile, 65536) if hard_nofile > 0 else 4096
    os.closerange(3, cap)
    fd_closed = True

# RLIMITs
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))
resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))

# Hardening prctl: DUMPABLE=0, NO_NEW_PRIVS=1
if libc.prctl(4, 0, 0, 0, 0) != 0:
    os._exit(91)
if libc.prctl(38, 1, 0, 0, 0) != 0:
    os._exit(92)

uid_slot = int(sys.argv[1])
cfg = json.loads(sys.argv[2])
modules = list(cfg.get("modules") or [])
rel_files = list(cfg.get("rel_files") or [])

os.setgroups([])
os.setgid(uid_slot)
os.setuid(uid_slot)
assert os.geteuid() == uid_slot and os.getegid() == uid_slot

# Runtime isolation assertions from inside the dropped-privilege child
stage_write_blocked = False
try:
    open("/run/box/stage/pwn_test", "w").close()
except OSError as e:
    stage_write_blocked = e.errno in (errno.EACCES, errno.EROFS)

net_blocked_child = False
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.3)
    s.connect(("192.0.2.10", 22))
    s.close()
except OSError:
    net_blocked_child = True

tmp_cap_ok = False
try:
    for i in range(4):
        with open(f"/tmp/fill_{i}", "wb") as f:
            f.write(b"0" * (8 * 1024 * 1024))
except OSError as e:
    tmp_cap_ok = (e.errno == errno.ENOSPC)

mnt_absent = not os.path.exists("/mnt/c/Windows")
interop_absent_child = False
try:
    os.stat("/proc/sys/fs/binfmt_misc/WSLInterop")
except OSError as e:
    interop_absent_child = e.errno in (errno.EACCES, errno.ENOENT)

sys.path.insert(0, "/run/box/stage")
results = {}
file_results = []
all_ok = True

# Capture stdout during target imports so noisy/spoofing code cannot corrupt fd 1 JSON frame
_sink = io.StringIO()
with contextlib.redirect_stdout(_sink):
    for mod in modules:
        try:
            m = importlib.import_module(mod)
            results[mod] = {"ok": True, "file": getattr(m, "__file__", "")}
        except Exception as exc:
            all_ok = False
            results[mod] = {"ok": False, "error": f"{type(exc).__name__}:{str(exc)[:240]}"}

    stage_root = pathlib.Path("/run/box/stage")
    for idx, rf in enumerate(rel_files):
        fp = stage_root / pathlib.Path(*rf.split("/"))
        try:
            parts = rf.split("/")
            if len(parts) > 1 and (fp.parent / "__init__.py").is_file():
                pkg_name = ".".join(parts[:-1])
                if fp.stem == "__init__":
                    m = importlib.import_module(pkg_name)
                else:
                    m = importlib.import_module(f"{pkg_name}.{fp.stem}")
                file_results.append({"rel": rf, "rc": 0, "exc": None, "resolved_via": "wsl2_sandbox_pkg"})
            else:
                spec = importlib.util.spec_from_file_location(f"_rsi_wsl_cold_{idx}", str(fp))
                if spec is None or spec.loader is None:
                    raise ImportError(f"spec_unavailable:{rf}")
                mod_obj = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = mod_obj
                try:
                    spec.loader.exec_module(mod_obj)
                except Exception:
                    sys.modules.pop(spec.name, None)
                    raise
                file_results.append({"rel": rf, "rc": 0, "exc": None, "resolved_via": "wsl2_sandbox_file"})
        except Exception as exc:
            all_ok = False
            file_results.append({"rel": rf, "rc": 1, "exc": f"{type(exc).__name__}: {str(exc)[:240]}", "resolved_via": "failed"})

frame = {
    "uid": os.geteuid(),
    "gid": os.getegid(),
    "py_ver": sys.version.split()[0],
    "crypto_ver": cryptography.__version__,
    "openssl_ver": ssl.OPENSSL_VERSION,
    "tzname": list(time.tzname),
    "lc_all": os.environ.get("LC_ALL", ""),
    "fd_closed": fd_closed,
    "rlimits_applied": True,
    "stage_write_blocked": stage_write_blocked,
    "net_blocked_child": net_blocked_child,
    "tmp_cap_ok": tmp_cap_ok,
    "mnt_absent": mnt_absent,
    "interop_absent_child": interop_absent_child,
    "imports": results,
    "file_results": file_results,
    "all_ok": all_ok,
}
data = (json.dumps(frame, ensure_ascii=True) + "\n").encode("utf-8")
if len(data) > 512 * 1024:
    os._exit(95)
os.write(1, data)
os._exit(0 if all_ok else 2)
"""

# Trusted inner parent running inside private unshare namespace (never imports target code).
_INNER_RUNNER = r"""
import ctypes, errno, hashlib, json, os, pathlib, resource, socket, stat, subprocess, sys, time

cfg = json.loads(sys.argv[1])
stage_src = cfg["stage_src"]
expected_tree_sha = cfg["expected_tree_sha256"]
uid_slot = int(cfg["uid_slot"])
modules = cfg["modules"]
rel_files = cfg["rel_files"]
enforce_abi = bool(cfg.get("enforce_abi", True))
expected_py = cfg["expected_py"]
expected_crypto = cfg["expected_crypto"]
expected_openssl = cfg["expected_openssl"]
expected_tz = tuple(cfg["expected_tz"])
expected_lc_all = cfg["expected_lc_all"]
child_code = cfg["child_code"]

def run_cmd(argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"cmd_failed:{argv}:{r.returncode}:{r.stderr[:200]}")

# 1. rprivate /
run_cmd(["mount", "--make-rprivate", "/"])

# 2. Reverse umount -l of host/DrvFs/drivers/run/WSL/binfmt_misc
targets = []
with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as mf:
    for line in mf:
        parts = line.split()
        if len(parts) < 5:
            continue
        mp = parts[4]
        if (
            mp.startswith("/mnt/")
            or mp == "/mnt"
            or mp.startswith("/run/WSL")
            or mp.startswith("/proc/sys/fs/binfmt_misc")
            or mp.startswith("/usr/lib/wsl/drivers")
        ):
            targets.append(mp)
for mp in sorted(set(targets), key=len, reverse=True):
    r = subprocess.run(["umount", "-l", mp], stderr=subprocess.DEVNULL)
    if r.returncode != 0:
        subprocess.run(
            ["mount", "-t", "tmpfs", "-o", "ro,nosuid,nodev,noexec,size=1m,mode=000", "tmpfs", mp],
            stderr=subprocess.DEVNULL,
        )

# 3. Fresh 16m tmpfs /run + /run/box/{stage,tmp,dev}
run_cmd(["mount", "-t", "tmpfs", "-o", "nosuid,nodev,noexec,mode=0755,size=16m", "tmpfs", "/run"])
os.makedirs("/run/box/stage", mode=0o755, exist_ok=True)
os.makedirs("/run/box/tmp", mode=0o700, exist_ok=True)
os.makedirs("/run/box/dev", mode=0o755, exist_ok=True)
os.chmod("/run/box", 0o711)

# 4. Two-step bind + remount,bind,ro,nosuid,nodev,noexec on /run/box/stage
run_cmd(["mount", "--bind", stage_src, "/run/box/stage"])
run_cmd(["mount", "-o", "remount,bind,ro,nosuid,nodev,noexec", "/run/box/stage"])

# 5. Post-remount stage_tree_sha256 verify
entries = []
stage_root_p = "/run/box/stage"
for r, dirs, files in os.walk(stage_root_p):
    dirs.sort()
    files.sort()
    for fn in files:
        fp = os.path.join(r, fn)
        rel = os.path.relpath(fp, stage_root_p).replace(os.sep, "/")
        st = os.lstat(fp)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"non_reg_post_remount:{rel}")
        h = hashlib.sha256()
        with open(fp, "rb") as f:
            for ch in iter(lambda: f.read(1048576), b""):
                h.update(ch)
        entries.append((rel, st.st_size, h.hexdigest()))
h = hashlib.sha256()
for rel, sz, sha in sorted(entries, key=lambda x: x[0]):
    h.update(f"{rel}\0{sz}\0{sha}\n".encode("utf-8"))
post_sha = h.hexdigest()
if post_sha != expected_tree_sha:
    raise RuntimeError(f"post_remount_sha_mismatch:{post_sha}!={expected_tree_sha}")

# 6. 64m tmpfs /run/box/tmp (uid/gid pinned)
run_cmd([
    "mount", "-t", "tmpfs",
    "-o", f"nosuid,nodev,noexec,mode=0700,uid={uid_slot},gid={uid_slot},size=64m",
    "tmpfs", "/run/box/tmp",
])

# 7. 1m tmpfs /run/box/dev + bind /dev/{null,zero,urandom,full}
run_cmd(["mount", "-t", "tmpfs", "-o", "nosuid,noexec,mode=0755,size=1m", "tmpfs", "/run/box/dev"])
for devn in ("null", "zero", "urandom", "full"):
    target = f"/run/box/dev/{devn}"
    open(target, "wb").close()
    run_cmd(["mount", "--bind", f"/dev/{devn}", target])
    run_cmd(["mount", "-o", "remount,bind,nosuid,noexec", target])

# 8. 16m tmpfs over /tmp, /var/tmp, /dev/shm; cd /run/box/tmp
for m in ("/tmp", "/var/tmp", "/dev/shm"):
    run_cmd(["mount", "-t", "tmpfs", "-o", "nosuid,nodev,noexec,mode=1777,size=16m", "tmpfs", m])
os.chdir("/run/box/tmp")

# 9. Verify /proc/self/mountinfo invariants
mount_lines = open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace").read().splitlines()
drvfs_masked = True
stage_ro = False
capped_mounts = set()
for line in mount_lines:
    parts = line.split()
    if len(parts) < 6:
        continue
    mp = parts[4]
    opts = set(parts[5].split(","))
    sep = parts.index("-")
    fstype = parts[sep + 1]
    if mp.startswith("/mnt/") or mp.startswith("/usr/lib/wsl/drivers") or mp.startswith("/run/WSL") or fstype in ("9p", "drvfs"):
        drvfs_masked = False
    if mp == "/run/box/stage":
        stage_ro = ("ro" in opts and "nosuid" in opts and "nodev" in opts and "noexec" in opts)
    if mp in ("/run", "/run/box/tmp", "/tmp", "/var/tmp", "/dev/shm"):
        if fstype == "tmpfs" and "nosuid" in opts and "nodev" in opts and "noexec" in opts:
            capped_mounts.add(mp)

interop_masked = False
try:
    os.stat("/proc/sys/fs/binfmt_misc/WSLInterop")
except OSError as e:
    interop_masked = e.errno in (errno.EACCES, errno.ENOENT)

net_isolated = False
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.3)
    s.connect(("192.0.2.10", 22))
    s.close()
except OSError:
    net_isolated = True

run_tmp_var_shm_capped = capped_mounts == {"/run", "/run/box/tmp", "/tmp", "/var/tmp", "/dev/shm"}

# 10. 2-process verifier: spawn unprivileged inner child
child_env = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/run/box/tmp",
    "TMPDIR": "/run/box/tmp",
    "TZ": "UTC",
    "LC_ALL": expected_lc_all,
    "LANG": expected_lc_all,
}
child_cfg = json.dumps({"modules": modules, "rel_files": rel_files})
proc = subprocess.Popen(
    ["/usr/bin/python3", "-I", "-B", "-X", "utf8", "-c", child_code, str(uid_slot), child_cfg],
    env=child_env,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
out_b, err_b = proc.communicate(timeout=30)
child_rc = proc.returncode
if child_rc not in (0, 2):
    raise RuntimeError(f"inner_child_crashed:rc={child_rc}:stderr={err_b.decode('utf-8','replace')[:400]}:stdout={out_b.decode('utf-8','replace')[:400]}")

raw_line = out_b.decode("utf-8").strip()
if not raw_line or len(raw_line) > 512 * 1024:
    raise RuntimeError(f"inner_child_bad_frame_len:{len(raw_line)}")
frame = json.loads(raw_line)

# Independent parent verification
if frame.get("uid") != uid_slot or frame.get("gid") != uid_slot:
    raise RuntimeError(f"uid_gid_mismatch:{frame.get('uid')}:{frame.get('gid')}:{uid_slot}")
abi_errors = []
if enforce_abi:
    if frame.get("py_ver") != expected_py:
        abi_errors.append(f"py_ver:{frame.get('py_ver')}!={expected_py}")
    if frame.get("crypto_ver") != expected_crypto:
        abi_errors.append(f"crypto_ver:{frame.get('crypto_ver')}!={expected_crypto}")
    if frame.get("openssl_ver") != expected_openssl:
        abi_errors.append(f"openssl_ver:{frame.get('openssl_ver')}!={expected_openssl}")
    if tuple(frame.get("tzname") or ()) != expected_tz:
        abi_errors.append(f"tzname:{frame.get('tzname')}!={list(expected_tz)}")
    if frame.get("lc_all") != expected_lc_all:
        abi_errors.append(f"lc_all:{frame.get('lc_all')}!={expected_lc_all}")

sandbox_flags = {
    "net_isolated": bool(net_isolated and frame.get("net_blocked_child")),
    "drvfs_masked": bool(drvfs_masked and frame.get("mnt_absent")),
    "interop_masked": bool(interop_masked and frame.get("interop_absent_child")),
    "mount_ro": bool(stage_ro and frame.get("stage_write_blocked")),
    "run_tmp_var_shm_capped": bool(run_tmp_var_shm_capped and frame.get("tmp_cap_ok")),
    "fd_closed": bool(frame.get("fd_closed")),
    "rlimits_applied": bool(frame.get("rlimits_applied")),
    "two_process_verifier": True,
}

ok = (child_rc == 0 and frame.get("all_ok") is True and not abi_errors and all(sandbox_flags.values()))
report = {
    "ok": ok,
    "child_rc": child_rc,
    "uid": frame["uid"],
    "gid": frame["gid"],
    "py_ver": frame["py_ver"],
    "crypto_ver": frame["crypto_ver"],
    "openssl_ver": frame["openssl_ver"],
    "tzname": frame["tzname"],
    "lc_all": frame["lc_all"],
    "abi_errors": abi_errors,
    "post_remount_tree_sha256": post_sha,
    "sandbox_flags": sandbox_flags,
    "imports": frame.get("imports") or {},
    "file_results": frame.get("file_results") or [],
}
print(json.dumps(report, ensure_ascii=True), flush=True)
"""

# Trusted WSL2 bootstrap (runs as root in WSL2, never imports target code).
_WSL_BOOTSTRAP = r'''
import ctypes, errno, fcntl, hashlib, json, os, pathlib, select, shutil, signal, stat, subprocess, sys, tempfile, threading, time

_SHADOW_DISALLOWED = {"cryptography", "sitecustomize", "usercustomize", "fcntl"}

def _read_frame():
    hdr = b""
    while not hdr.endswith(b"\n"):
        ch = os.read(0, 1)
        if not ch:
            raise RuntimeError("eof_reading_header")
        hdr += ch
        if len(hdr) > 32:
            raise RuntimeError("header_too_long")
    n = int(hdr.strip())
    if n <= 0 or n > 4 * 1024 * 1024:
        raise RuntimeError(f"bad_payload_len:{n}")
    buf = bytearray()
    while len(buf) < n:
        chunk = os.read(0, min(65536, n - len(buf)))
        if not chunk:
            raise RuntimeError("eof_reading_payload")
        buf.extend(chunk)
    return json.loads(buf.decode("utf-8"))

def _compute_tree_sha(root_dir):
    entries = []
    for r, dirs, files in os.walk(root_dir):
        dirs.sort()
        files.sort()
        for fn in files:
            fp = os.path.join(r, fn)
            rel = os.path.relpath(fp, root_dir).replace(os.sep, "/")
            st = os.lstat(fp)
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"non_regular_in_stage:{rel}")
            h = hashlib.sha256()
            with open(fp, "rb") as f:
                for ch in iter(lambda: f.read(1048576), b""):
                    h.update(ch)
            entries.append((rel, st.st_size, h.hexdigest()))
    h = hashlib.sha256()
    for rel, sz, sha in sorted(entries, key=lambda x: x[0]):
        h.update(f"{rel}\0{sz}\0{sha}\n".encode("utf-8"))
    return h.hexdigest(), len(entries)

def _copy_tree_nofollow(src_root, dst_root, *, overwrite=False):
    os.makedirs(dst_root, mode=0o755, exist_ok=True)
    for r, dirs, files in os.walk(src_root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        rel_dir = os.path.relpath(r, src_root)
        target_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
        os.makedirs(target_dir, mode=0o755, exist_ok=True)
        for d in dirs:
            dp = os.path.join(r, d)
            if os.path.islink(dp):
                raise RuntimeError(f"symlink_in_mirror_dir:{dp}")
        for fn in sorted(files):
            if fn.endswith(".pyc"):
                continue
            sp = os.path.join(r, fn)
            sfd = os.open(sp, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                st = os.fstat(sfd)
                if not stat.S_ISREG(st.st_mode):
                    raise RuntimeError(f"non_regular_in_mirror:{sp}")
                tp = os.path.join(target_dir, fn)
                if overwrite and os.path.exists(tp):
                    os.chmod(tp, 0o600)
                    os.unlink(tp)
                elif os.path.exists(tp):
                    continue
                tfd = os.open(tp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o444)
                try:
                    while True:
                        chunk = os.read(sfd, 1048576)
                        if not chunk:
                            break
                        os.write(tfd, chunk)
                finally:
                    os.close(tfd)
            finally:
                os.close(sfd)

def _chmod_stage_ro(dst_root):
    for r, dirs, files in os.walk(dst_root, topdown=False):
        for fn in files:
            os.chmod(os.path.join(r, fn), 0o444)
        for d in dirs:
            os.chmod(os.path.join(r, d), 0o555)
    os.chmod(dst_root, 0o555)

def _assert_no_shadow(stage_root):
    stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
    forbidden = stdlib_names | _SHADOW_DISALLOWED
    for name in os.listdir(stage_root):
        if name.endswith(".pth"):
            raise RuntimeError(f"pth_file_rejected:{name}")
        stem = name[:-3] if name.endswith(".py") else name
        if stem in forbidden:
            raise RuntimeError(f"shadow_module_rejected:{name}")

def _sweep_stale_dirs():
    now = time.time()
    for name in os.listdir("/tmp"):
        if not name.startswith("rsi_cold."):
            continue
        dp = os.path.join("/tmp", name)
        if not os.path.isdir(dp) or os.path.islink(dp):
            continue
        try:
            if now - os.stat(dp).st_mtime < 600:
                continue
        except OSError:
            continue
        lock_path = os.path.join(dp, ".run.lock")
        try:
            lfd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        except OSError:
            continue
        try:
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as mf:
                nested = []
                for line in mf:
                    parts = line.split()
                    if len(parts) > 4 and (parts[4] == dp or parts[4].startswith(dp + "/")):
                        nested.append(parts[4])
            for mp in sorted(nested, key=len, reverse=True):
                subprocess.run(["umount", "-l", mp], stderr=subprocess.DEVNULL)
            subprocess.run(["chmod", "-R", "u+w", dp], stderr=subprocess.DEVNULL)
            shutil.rmtree(dp, ignore_errors=True)
        finally:
            os.close(lfd)

def _acquire_uid_slot(uid_min, uid_max):
    lock_dir = "/tmp/rsi_cold_locks"
    os.makedirs(lock_dir, mode=0o700, exist_ok=True)
    for uid in range(uid_min, uid_max + 1):
        lp = os.path.join(lock_dir, f"uid_{uid}.lock")
        fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return uid, fd
        except BlockingIOError:
            os.close(fd)
    raise RuntimeError("wsl_fallback_failed:uid_pool_exhausted")

def main():
    _sweep_stale_dirs()
    payload = _read_frame()
    timeout_s = float(payload.get("timeout_s", 45))
    uid_min, uid_max = int(payload["uid_min"]), int(payload["uid_max"])

    d_path = tempfile.mkdtemp(prefix="rsi_cold.", dir="/tmp")
    run_lock_fd = os.open(os.path.join(d_path, ".run.lock"), os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(run_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    uid_slot, uid_lock_fd = _acquire_uid_slot(uid_min, uid_max)

    stage_root = os.path.join(d_path, "stage")
    unshare_proc = None
    reap_lock = threading.Lock()
    child_reaped = False
    watchdog = None
    self_r, self_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    done_r, done_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)

    def _sig_handler(_signum, _frame):
        try:
            os.write(self_w, b"\x01")
        except BlockingIOError:
            pass
        except OSError:
            pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _sig_handler)

    try:
        os.makedirs(stage_root, mode=0o755, exist_ok=True)
        for src_entry in payload["copy_specs"]:
            dst_sub = os.path.join(stage_root, src_entry["dst_rel"]) if src_entry["dst_rel"] else stage_root
            _copy_tree_nofollow(src_entry["src_wsl"], dst_sub, overwrite=bool(src_entry.get("overwrite", False)))
        _assert_no_shadow(stage_root)
        pre_sha, pre_count = _compute_tree_sha(stage_root)
        exp_sha = payload.get("expected_tree_sha256") or pre_sha
        if payload.get("expected_tree_sha256") and pre_sha != payload["expected_tree_sha256"]:
            raise RuntimeError(f"pre_unshare_tree_sha_mismatch:{pre_sha}!={payload['expected_tree_sha256']}")
        _chmod_stage_ro(stage_root)

        inner_cfg = json.dumps({
            "stage_src": stage_root,
            "expected_tree_sha256": exp_sha,
            "uid_slot": uid_slot,
            "modules": payload["modules"],
            "rel_files": payload["rel_files"],
            "enforce_abi": bool(payload.get("enforce_abi", True)),
            "expected_py": payload["expected_py"],
            "expected_crypto": payload["expected_crypto"],
            "expected_openssl": payload["expected_openssl"],
            "expected_tz": payload["expected_tz"],
            "expected_lc_all": payload["expected_lc_all"],
            "child_code": payload["child_code"],
        })

        # Pre-cache everything before fork() — zero alloc/imports in preexec_fn
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        boot_pid = os.getpid()
        sigkill = signal.SIGKILL

        def _preexec():
            os.setsid()
            if libc.prctl(1, sigkill, 0, 0, 0) != 0:
                os._exit(137)
            if os.getppid() != boot_pid:
                os._exit(137)

        unshare_proc = subprocess.Popen(
            [
                "unshare", "--propagation", "private", "--kill-child=SIGKILL",
                "-mpfn", "--mount-proc",
                "/usr/bin/python3", "-I", "-u", "-B", "-c", payload["inner_runner"], inner_cfg,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            preexec_fn=_preexec,
        )
        unshare_pgid = unshare_proc.pid

        def _watchdog():
            deadline = time.monotonic() + timeout_s
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                rlist, _, _ = select.select([0, self_r, done_r], [], [], rem)
                if done_r in rlist:
                    return
                if self_r in rlist:
                    break
                if 0 in rlist:
                    try:
                        b = os.read(0, 1)
                        if b == b"":
                            break
                    except OSError:
                        break
            with reap_lock:
                if not child_reaped:
                    try:
                        os.killpg(unshare_pgid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

        watchdog = threading.Thread(target=_watchdog, daemon=True)
        watchdog.start()

        out_chunks = []
        err_chunks = []
        def _drain(stream, bucket):
            try:
                while True:
                    c = stream.read(65536)
                    if not c:
                        break
                    if sum(len(x) for x in bucket) < 1024 * 1024:
                        bucket.append(c)
            except Exception:
                pass

        t_out = threading.Thread(target=_drain, args=(unshare_proc.stdout, out_chunks), daemon=True)
        t_err = threading.Thread(target=_drain, args=(unshare_proc.stderr, err_chunks), daemon=True)
        t_out.start()
        t_err.start()

        # Pin PGID until exited via WNOWAIT
        os.waitid(os.P_PID, unshare_proc.pid, os.WEXITED | os.WNOWAIT)
        with reap_lock:
            child_reaped = True
        try:
            os.write(done_w, b"\x01")
        except OSError:
            pass
        rc = unshare_proc.wait()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        watchdog.join(timeout=2.0)

        out_b = b"".join(out_chunks)
        err_b = b"".join(err_chunks)
        if rc != 0:
            raise RuntimeError(f"unshare_failed:rc={rc}:stderr={err_b.decode('utf-8','replace')[:500]}")
        res = json.loads(out_b.decode("utf-8").strip())
        res["pre_unshare_file_count"] = pre_count
        res["host_run_box_clean"] = not os.path.exists("/run/box")
        print(json.dumps(res, ensure_ascii=True), flush=True)
    finally:
        if unshare_proc is not None and not child_reaped:
            with reap_lock:
                if not child_reaped:
                    try:
                        os.killpg(unshare_proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
            try:
                unshare_proc.wait(timeout=3)
            except Exception:
                pass
        try:
            os.write(done_w, b"\x01")
        except OSError:
            pass
        if watchdog is not None:
            watchdog.join(timeout=2.0)
        for fd in (self_r, self_w, done_r, done_w):
            try:
                os.close(fd)
            except OSError:
                pass
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as mf:
            for line in mf:
                parts = line.split()
                if len(parts) > 4 and (parts[4] == d_path or parts[4].startswith(d_path + "/")):
                    subprocess.run(["umount", "-l", parts[4]], stderr=subprocess.DEVNULL)
        subprocess.run(["chmod", "-R", "u+w", d_path], stderr=subprocess.DEVNULL)
        shutil.rmtree(d_path, ignore_errors=True)
        os.close(uid_lock_fd)
        os.close(run_lock_fd)

main()
'''


def _build_cold_start_runtime(
    *,
    runtime: str,
    wsl_distro: str | None,
    raw: dict[str, Any] | None,
    truncated: bool,
    fallback_error: str | None,
) -> dict[str, Any]:
    flags_in = (raw or {}).get("sandbox_flags") if isinstance((raw or {}).get("sandbox_flags"), dict) else {}
    flags = {k: bool(flags_in.get(k) is True) for k in REQUIRED_SANDBOX_FLAGS}
    return {
        "runtime": runtime,
        "wsl_distro": wsl_distro,
        "uid": (raw or {}).get("uid"),
        "gid": (raw or {}).get("gid"),
        "py_ver": (raw or {}).get("py_ver"),
        "crypto_ver": (raw or {}).get("crypto_ver"),
        "openssl_ver": (raw or {}).get("openssl_ver"),
        "tzname": (raw or {}).get("tzname"),
        "lc_all": (raw or {}).get("lc_all"),
        "stage_tree_sha256": (raw or {}).get("post_remount_tree_sha256"),
        "host_run_box_clean": (raw or {}).get("host_run_box_clean"),
        "abi_errors": list((raw or {}).get("abi_errors") or []),
        "truncated": bool(truncated),
        "fallback_error": fallback_error,
        **flags,
    }


def _run_wsl_payload(payload: dict[str, Any], timeout_s: float = 60.0) -> tuple[str, dict[str, Any]]:
    import threading

    distro = select_wsl_distro()
    raw_payload = json.dumps(payload, ensure_ascii=True).encode("utf-8")
    framed = f"{len(raw_payload)}\n".encode("ascii") + raw_payload

    proc = subprocess.Popen(
        [
            "wsl.exe", "--cd", "/tmp", "-d", distro, "--",
            "/usr/bin/python3", "-I", "-u", "-B", "-c", _WSL_BOOTSTRAP,
        ],
        shell=False,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_scrubbed_wsl_env(),
        creationflags=_NO_WINDOW,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_truncated = [False]
    err_truncated = [False]

    def _drain(stream: Any, bucket: list[bytes], cap: int, trunc_flag: list[bool] | None = None) -> None:
        total = 0
        try:
            while True:
                blk = stream.read(65536)
                if not blk:
                    break
                if total < cap:
                    keep = blk[:cap - total]
                    bucket.append(keep)
                    total += len(keep)
                    if len(keep) < len(blk) and trunc_flag is not None:
                        trunc_flag[0] = True
                elif trunc_flag is not None:
                    trunc_flag[0] = True
        except OSError:
            pass

    def _feed_stdin() -> None:
        try:
            proc.stdin.write(framed)
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks, 2 * 1024 * 1024, out_truncated), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks, 1024 * 1024, err_truncated), daemon=True)
    t_in = threading.Thread(target=_feed_stdin, daemon=True)
    t_out.start()
    t_err.start()
    t_in.start()
    # Keep stdin open until child exits so _WSL_BOOTSTRAP watchdog does not interpret EOF as parent abort.
    try:
        rc = proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        _kill_proc_tree_and_drain(proc, drain_timeout_s=5.0, drain_pipes=False)
        raise MirrorError("wsl_fallback_failed:timeout")
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
    t_in.join(timeout=1.0)
    t_out.join(timeout=3.0)
    t_err.join(timeout=3.0)
    out_b = b"".join(out_chunks)
    err_b = b"".join(err_chunks)
    err_raw = _decode_wsl_output(err_b or b"", host_list=False).strip()
    if err_truncated[0]:
        # Drop potentially bisected trailing token at the 1 MiB cap before redaction.
        cut = max(err_raw.rfind("\n"), err_raw.rfind(" "), err_raw.rfind("\t"))
        err_raw = (err_raw[:cut] if cut >= 0 else "") + " [STDERR_TRUNCATED]"
    err_safe = _redact_and_truncate(err_raw, limit=400)
    if rc != 0:
        raise MirrorError(f"wsl_fallback_failed:rc={rc}:err={err_safe}")
    if out_truncated[0]:
        raise MirrorError("wsl_fallback_failed:stdout_truncated")
    out_decoded = _decode_wsl_output(out_b or b"", host_list=False)
    out_lines = [ln.strip() for ln in out_decoded.splitlines() if ln.strip()]
    out_line = out_lines[0] if out_lines else ""
    try:
        res = json.loads(out_line)
    except Exception as exc:
        raise MirrorError(f"wsl_fallback_failed:bad_json:{type(exc).__name__}:{_redact_and_truncate(err_raw, limit=200)}")
    if not isinstance(res, dict):
        raise MirrorError("wsl_fallback_failed:non_dict_response")
    return distro, res


def run_wsl_sandboxed_imports(
    target_root: pathlib.Path,
    py_files: list[pathlib.Path] | None = None,
    validated_import_paths: list[str] | None = None,
    *,
    modules: list[str] | tuple[str, ...] | None = None,
    expected_tree_sha256: str | None = None,
    uid_min: int = DEFAULT_UID_MIN,
    uid_max: int = DEFAULT_UID_MAX,
    enforce_abi: bool = True,
    expected_py: str = EXPECTED_PY_VER,
    expected_crypto: str = EXPECTED_CRYPTO_VER,
    expected_openssl: str = EXPECTED_OPENSSL_VER,
    expected_tz: tuple[str, ...] = EXPECTED_TZ_NAMES,
    expected_lc_all: str = EXPECTED_LC_ALL,
    truncated: bool = False,
    skipped_count: int = 0,
    posix_fallback_modules: list[str] | None = None,
    windows_failures_replaced: int = 0,
    timeout_s: float = 45.0,
) -> dict[str, Any]:
    """Execute cold-start imports inside the full v12 kernel-isolated Linux namespace sandbox.

    Supports both full mirror mode (passing `modules=` and `expected_tree_sha256=`)
    and reality_probes.py overlay mode (passing `py_files=` and `validated_import_paths=`).
    Never returns silent None on failure; always populates explicit `fallback_error`.
    """
    t_root = pathlib.Path(target_root).resolve()
    imp_paths = [pathlib.Path(p).resolve() for p in (validated_import_paths or [])]
    rel_files: list[str] = []
    if py_files:
        for fp in py_files:
            rel = fp.resolve().relative_to(t_root).as_posix()
            rel_files.append(validate_ntfs_relpath(rel))

    copy_specs: list[dict[str, Any]] = []
    try:
        # Overlay import_paths first (lower priority), then target_root (overwrite=True)
        for ip in imp_paths:
            check_not_reparse(ip)
            copy_specs.append({"src_wsl": win_to_wsl_path(ip), "dst_rel": "", "overwrite": False})
        check_not_reparse(t_root)
        # Canonical mirror shortcut: if modules mode and target_root contains app/ directly
        if modules and not py_files and (t_root / "app").is_dir():
            check_not_reparse(t_root / "app")
            copy_specs.append({"src_wsl": win_to_wsl_path(t_root / "app"), "dst_rel": "app", "overwrite": True})
        else:
            copy_specs.append({"src_wsl": win_to_wsl_path(t_root), "dst_rel": "", "overwrite": True})
    except MirrorError as exc:
        err_msg = str(exc) if str(exc).startswith("wsl_fallback_failed:") else f"wsl_fallback_failed:{exc}"
        rt = _build_cold_start_runtime(
            runtime="wsl2:unavailable",
            wsl_distro=None,
            raw=None,
            truncated=truncated,
            fallback_error=err_msg,
        )
        return {
            "probe_status": "FAIL",
            "checked_count": len(rel_files) + len(modules or ()),
            "failure_count": 1,
            "import_paths_count": len(imp_paths),
            "runtime": "wsl2:unavailable",
            "fallback_error": err_msg,
            "truncated": bool(truncated),
            "skipped_count": skipped_count,
            "posix_fallback_modules": sorted(posix_fallback_modules or []),
            "windows_failures_replaced": windows_failures_replaced,
            "cold_start_runtime": rt,
            "results": [{"file": "<wsl2_sandbox>", "rc": 1, "exception": err_msg, "resolved_via": "failed"}],
        }

    payload = {
        "copy_specs": copy_specs,
        "expected_tree_sha256": expected_tree_sha256,
        "uid_min": uid_min,
        "uid_max": uid_max,
        "modules": list(modules or ()),
        "rel_files": rel_files,
        "enforce_abi": bool(enforce_abi),
        "expected_py": expected_py,
        "expected_crypto": expected_crypto,
        "expected_openssl": expected_openssl,
        "expected_tz": list(expected_tz),
        "expected_lc_all": expected_lc_all,
        "timeout_s": float(timeout_s),
        "inner_runner": _INNER_RUNNER,
        "child_code": _CHILD_CODE,
    }
    try:
        distro, raw = _run_wsl_payload(payload, timeout_s=timeout_s + 20.0)
    except MirrorError as exc:
        err_msg = str(exc) if str(exc).startswith("wsl_fallback_failed:") else f"wsl_fallback_failed:{exc}"
        rt = _build_cold_start_runtime(
            runtime="wsl2:failed",
            wsl_distro=None,
            raw=None,
            truncated=truncated,
            fallback_error=err_msg,
        )
        return {
            "probe_status": "FAIL",
            "checked_count": len(rel_files) + len(modules or ()),
            "failure_count": 1,
            "import_paths_count": len(imp_paths),
            "runtime": "wsl2:failed",
            "fallback_error": err_msg,
            "truncated": bool(truncated),
            "skipped_count": skipped_count,
            "posix_fallback_modules": sorted(posix_fallback_modules or []),
            "windows_failures_replaced": windows_failures_replaced,
            "cold_start_runtime": rt,
            "results": [{"file": "<wsl2_sandbox>", "rc": 1, "exception": err_msg, "resolved_via": "failed"}],
        }

    flags_raw = raw.get("sandbox_flags") if isinstance(raw.get("sandbox_flags"), dict) else {}
    flags_ok = all(flags_raw.get(k) is True for k in REQUIRED_SANDBOX_FLAGS)
    abi_errors = list(raw.get("abi_errors") or [])
    fallback_error: str | None = None
    if not flags_ok:
        missing_flags = [k for k in REQUIRED_SANDBOX_FLAGS if flags_raw.get(k) is not True]
        fallback_error = f"wsl_fallback_failed:sandbox_flags_false:{','.join(missing_flags)}"
    elif abi_errors:
        fallback_error = f"wsl_fallback_failed:abi_mismatch:{','.join(abi_errors)}"
    elif truncated:
        fallback_error = "wsl_fallback_failed:COLD_START_TRUNCATED"

    rt = _build_cold_start_runtime(
        runtime=f"wsl2:{distro}",
        wsl_distro=distro,
        raw=raw,
        truncated=truncated,
        fallback_error=fallback_error,
    )

    wsl_results: list[dict[str, Any]] = []
    failures = 0
    for mod_name, info in sorted((raw.get("imports") or {}).items()):
        ok = bool(info.get("ok") is True)
        if not ok:
            failures += 1
        wsl_results.append({
            "file": mod_name,
            "rc": 0 if ok else 1,
            "exception": None if ok else info.get("error"),
            "resolved_via": "wsl2_sandbox_module" if ok else "failed",
            "runtime": f"wsl2:{distro}",
        })
    for item in (raw.get("file_results") or []):
        ok = item.get("rc") == 0
        if not ok:
            failures += 1
        wsl_results.append({
            "file": str(item.get("rel") or ""),
            "rc": int(item.get("rc", 1)),
            "exception": item.get("exc"),
            "resolved_via": str(item.get("resolved_via") or "wsl2_sandbox_file"),
            "runtime": f"wsl2:{distro}",
        })

    if not wsl_results:
        failures += 1
        fallback_error = fallback_error or "wsl_fallback_failed:empty_results"
        rt["fallback_error"] = fallback_error

    probe_ok = (failures == 0 and raw.get("ok") is True and fallback_error is None)
    return {
        "probe_status": "PASS" if probe_ok else "FAIL",
        "checked_count": len(wsl_results),
        "failure_count": failures if failures else (0 if probe_ok else 1),
        "import_paths_count": len(imp_paths),
        "runtime": f"wsl2:{distro}",
        "wsl_distro": distro,
        "fallback_error": fallback_error,
        "truncated": bool(truncated),
        "skipped_count": skipped_count,
        "posix_fallback_modules": sorted(posix_fallback_modules or []),
        "windows_failures_replaced": windows_failures_replaced,
        "cold_start_runtime": rt,
        "results": wsl_results,
    }


def is_all_posix_stdlib_failures(win_results: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """Return (True, sorted_posix_mods) iff every non-zero Windows failure is a POSIX-only stdlib module."""
    failed_items = [r for r in win_results if r.get("rc") != 0]
    if not failed_items:
        return False, []
    posix_mods: set[str] = set()
    for item in failed_items:
        exc_txt = str(item.get("exception") or "")
        m = _POSIX_ONLY_STDLIB_RE.search(exc_txt)
        if not m:
            return False, []
        posix_mods.add(m.group(1))
    return True, sorted(posix_mods)
