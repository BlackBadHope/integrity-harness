"""Windows TOCTOU-safe path confinement, ACLs, KnownFolder, and LockFileEx (spec v4.3 §3.3, §4)."""

from __future__ import annotations

import contextlib
import ctypes
from ctypes import wintypes
import msvcrt
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Iterator

from constants import RESERVED_WIN_DEVICES

_SLUG_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9._-]{0,62}[a-zA-Z0-9_-])?\Z")
_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:\\")

# Win32 constants
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_READ_CONTROL = 0x00020000
_WRITE_DAC = 0x00040000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3
_OPEN_ALWAYS = 4
_CREATE_NEW = 1
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SDDL_REVISION_1 = 1
_ERROR_ALREADY_EXISTS = 183
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_TYPE_DISK = 0x0001
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
_LOCKFILE_FAIL_IMMEDIATELY = 0x00000001
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_VOLUME_NAME_DOS = 0x0


class PathSecurityError(ValueError):
    """Raised on any path confinement, reparse point, hardlink, or syntax violation."""


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", wintypes.FILETIME),
        ("ftLastAccessTime", wintypes.FILETIME),
        ("ftLastWriteTime", wintypes.FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", wintypes.DWORD),
    ]


class _TOKEN_USER_STRUCT(ctypes.Structure):
    _fields_ = [
        ("User", _SID_AND_ATTRIBUTES),
    ]


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


_FOLDERID_LOCAL_APP_DATA = _GUID(
    0xF1B32785,
    0x6FBA,
    0x4FCF,
    (ctypes.c_ubyte * 8)(0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91),
)

_IS_WINDOWS = os.name == "nt"

if _IS_WINDOWS:
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    _ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.GetFileType.argtypes = [wintypes.HANDLE]
    _kernel32.GetFileType.restype = wintypes.DWORD
    _kernel32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    _kernel32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    _kernel32.LockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.LockFileEx.restype = wintypes.BOOL
    _kernel32.UnlockFileEx.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_OVERLAPPED),
    ]
    _kernel32.UnlockFileEx.restype = wintypes.BOOL
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

    _shell32.SHGetKnownFolderPath.argtypes = [
        ctypes.POINTER(_GUID),
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    _shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    _ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    _ole32.CoTaskMemFree.restype = None

    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.LPWSTR),
    ]
    _kernel32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_SECURITY_ATTRIBUTES)]
    _kernel32.CreateDirectoryW.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
    _advapi32.SetSecurityInfo.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    _advapi32.SetSecurityInfo.restype = wintypes.DWORD


def validate_slug(slug: str, label: str = "slug") -> str:
    if not isinstance(slug, str) or _SLUG_RE.fullmatch(slug) is None:
        raise PathSecurityError(f"invalid_{label}")
    stem = slug.split(".", 1)[0].rstrip(" .").upper()
    if stem in RESERVED_WIN_DEVICES or slug.rstrip(" .").upper() in RESERVED_WIN_DEVICES:
        raise PathSecurityError(f"reserved_{label}")
    return slug


def validate_path_syntax(raw_path: str | Path) -> str:
    raw = str(raw_path)
    if not raw or any(ord(ch) < 0x20 for ch in raw):
        raise PathSecurityError("empty_or_control_path")
    # Normalize slashes FIRST so mixed-slash UNC/device paths like /\srv/share cannot bypass!
    normalized = raw.replace("/", "\\")
    if normalized.startswith("\\\\"):
        raise PathSecurityError("unc_or_device_namespace_forbidden")
    if len(normalized) >= 2 and normalized[0].isalpha() and normalized[1] == ":":
        if not _DRIVE_ABS_RE.match(normalized):
            raise PathSecurityError("drive_relative_path_forbidden")
        rest = normalized[2:]
    else:
        rest = normalized
    if ":" in rest:
        raise PathSecurityError("ads_colon_forbidden")
    parts = normalized.split("\\")
    for idx, part in enumerate(parts):
        if idx == 0 and len(part) == 2 and part[0].isalpha() and part[1] == ":":
            continue
        if part == "":
            continue
        if part in (".", ".."):
            raise PathSecurityError("dot_segment_forbidden")
        if part != part.rstrip(" ."):
            raise PathSecurityError("trailing_dot_or_space_forbidden")
        stem = part.split(".", 1)[0].rstrip(" .").upper()
        if stem in RESERVED_WIN_DEVICES or part.upper() in RESERVED_WIN_DEVICES:
            raise PathSecurityError("reserved_device_name_forbidden")
    return normalized


def _strip_extended_prefix(final_path: str) -> str:
    if final_path.upper().startswith("\\\\?\\UNC\\"):
        raise PathSecurityError("final_path_unc_forbidden")
    if final_path.startswith("\\\\?\\"):
        return final_path[4:]
    return final_path


def _inspect_handle(
    handle: int,
    *,
    expect_dir: bool | None = None,
    check_single_link: bool = True,
    expected_abs: Path | None = None,
) -> str:
    ftype = _kernel32.GetFileType(handle)
    if ftype != _FILE_TYPE_DISK:
        raise PathSecurityError("non_disk_file_type")
    info = _BY_HANDLE_FILE_INFORMATION()
    if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise PathSecurityError(f"get_file_info_failed:{ctypes.get_last_error()}")
    if info.dwFileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise PathSecurityError("reparse_point_forbidden")
    is_dir = bool(info.dwFileAttributes & _FILE_ATTRIBUTE_DIRECTORY)
    if expect_dir is True and not is_dir:
        raise PathSecurityError("expected_directory")
    if expect_dir is False and is_dir:
        raise PathSecurityError("expected_regular_file")
    if not is_dir and check_single_link and info.nNumberOfLinks != 1:
        raise PathSecurityError(f"hardlink_forbidden:{info.nNumberOfLinks}")
    buf = ctypes.create_unicode_buffer(32768)
    length = _kernel32.GetFinalPathNameByHandleW(handle, buf, len(buf), _VOLUME_NAME_DOS)
    if length == 0 or length >= len(buf):
        raise PathSecurityError(f"final_path_failed:{ctypes.get_last_error()}")
    final_str = _strip_extended_prefix(buf.value)
    if expected_abs is not None and os.path.normcase(final_str) != os.path.normcase(str(expected_abs)):
        raise PathSecurityError("final_path_mismatch_toctou")
    return final_str


def _ancestor_chain(path: Path) -> list[Path]:
    parts = list(path.parts)
    if not parts:
        raise PathSecurityError("empty_parts")
    cur = Path(parts[0])
    chain = [cur]
    for seg in parts[1:]:
        cur = cur / seg
        chain.append(cur)
    return chain


def assert_no_reparse_ancestors(
    target: Path,
    *,
    allow_missing_leaf: bool = False,
    check_single_link: bool = True,
    expect_dir: bool | None = None,
) -> Path:
    """Walk every ancestor from drive root to target keeping handles open without FILE_SHARE_DELETE."""
    text = validate_path_syntax(target)
    abs_path = Path(os.path.abspath(text))
    if not _IS_WINDOWS:
        cur = Path(abs_path.anchor) if abs_path.anchor else Path("/")
        for idx, part in enumerate(abs_path.parts[1:]):
            cur = cur / part
            if cur.is_symlink():
                raise PathSecurityError("symlink_forbidden")
            is_last = idx == len(abs_path.parts) - 2
            if os.path.lexists(cur):
                st = os.lstat(cur)
                if not is_last and not stat.S_ISDIR(st.st_mode):
                    raise PathSecurityError("ancestor_not_directory")
                if is_last and expect_dir is True and not stat.S_ISDIR(st.st_mode):
                    raise PathSecurityError("expected_directory")
                if is_last and expect_dir is False and not stat.S_ISREG(st.st_mode):
                    raise PathSecurityError("expected_regular_file")
                if is_last and check_single_link and stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
                    raise PathSecurityError(f"hardlink_forbidden:{st.st_nlink}")
            elif not (allow_missing_leaf and is_last):
                raise PathSecurityError(f"missing_path:{cur.name}")
        return abs_path

    chain = _ancestor_chain(abs_path)
    last_idx = len(chain) - 1
    handles: list[int] = []
    try:
        for idx, node in enumerate(chain):
            is_last = idx == last_idx
            handle = _kernel32.CreateFileW(
                str(node),
                0,
                _FILE_SHARE_READ | _FILE_SHARE_WRITE,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if handle == _INVALID_HANDLE_VALUE or handle is None:
                err = ctypes.get_last_error()
                if allow_missing_leaf and is_last and err in (2, 3):
                    return abs_path
                raise PathSecurityError(f"open_ancestor_failed:{node.name}:err={err}")
            handles.append(handle)
            node_expect = True if not is_last else expect_dir
            final_str = _inspect_handle(
                handle,
                expect_dir=node_expect,
                check_single_link=(check_single_link and is_last),
                expected_abs=node,
            )
            if is_last:
                abs_path = Path(final_str)
    finally:
        for h in reversed(handles):
            _kernel32.CloseHandle(h)
    return abs_path


def _check_confined(candidate: Path, allowed_roots: tuple[Path, ...]) -> Path:
    cand_norm = Path(os.path.normcase(str(candidate)))
    for root in allowed_roots:
        root_final = assert_no_reparse_ancestors(root, allow_missing_leaf=False, check_single_link=False)
        root_norm = Path(os.path.normcase(str(root_final)))
        if cand_norm == root_norm or cand_norm.is_relative_to(root_norm):
            return candidate
    raise PathSecurityError("path_outside_allowed_root")


def verify_confined_path(
    raw_path: str | Path,
    allowed_roots: tuple[Path, ...],
    *,
    allow_missing_leaf: bool = False,
    expect_dir: bool | None = None,
    check_single_link: bool = True,
) -> Path:
    text = validate_path_syntax(raw_path)
    abs_path = Path(os.path.abspath(text))
    # First check lexical confinement before touching filesystem
    lex_norm = Path(os.path.normcase(str(abs_path)))
    lex_ok = False
    for root in allowed_roots:
        rn = Path(os.path.normcase(os.path.abspath(validate_path_syntax(root))))
        if lex_norm == rn or lex_norm.is_relative_to(rn):
            lex_ok = True
            break
    if not lex_ok:
        raise PathSecurityError("path_outside_allowed_root")

    final_path = assert_no_reparse_ancestors(
        abs_path,
        allow_missing_leaf=allow_missing_leaf,
        check_single_link=check_single_link,
        expect_dir=expect_dir,
    )
    return _check_confined(final_path, allowed_roots)


@contextlib.contextmanager
def hold_parent_dir_no_delete(parent_dir: Path) -> Iterator[Path]:
    """Hold parent directory handle WITHOUT FILE_SHARE_DELETE across atomic temp+replace on Windows."""
    text = validate_path_syntax(parent_dir)
    abs_parent = Path(os.path.abspath(text))
    assert_no_reparse_ancestors(abs_parent, allow_missing_leaf=False, check_single_link=False, expect_dir=True)
    if not _IS_WINDOWS:
        yield abs_parent
        return
    handle = _kernel32.CreateFileW(
        str(abs_parent),
        0,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == _INVALID_HANDLE_VALUE or handle is None:
        raise PathSecurityError(f"parent_lock_open_failed:err={ctypes.get_last_error()}")
    try:
        final_str = _inspect_handle(handle, expect_dir=True, check_single_link=False, expected_abs=abs_parent)
        yield Path(final_str)
    finally:
        _kernel32.CloseHandle(handle)


@contextlib.contextmanager
def open_verified_read_stream(raw_path: str | Path) -> Iterator[tuple[object, int]]:
    """Open a regular file handle-bound (no reparse, single hardlink, no FILE_SHARE_DELETE) yielding (fh, size)."""
    text = validate_path_syntax(raw_path)
    abs_path = Path(os.path.abspath(text))
    assert_no_reparse_ancestors(abs_path, allow_missing_leaf=False, check_single_link=True, expect_dir=False)
    if not _IS_WINDOWS:
        o_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(abs_path), o_flags)
        with os.fdopen(fd, "rb", closefd=True) as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise PathSecurityError("read_stream_not_single_link_regular")
            yield fh, int(st.st_size)
        return
    handle = _kernel32.CreateFileW(
        str(abs_path),
        _GENERIC_READ,
        _FILE_SHARE_READ,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == _INVALID_HANDLE_VALUE or handle is None:
        raise PathSecurityError(f"open_read_failed:err={ctypes.get_last_error()}")
    fd_win: int | None = None
    try:
        _inspect_handle(handle, expect_dir=False, check_single_link=True, expected_abs=abs_path)
        fd_win = msvcrt.open_osfhandle(int(handle), os.O_RDONLY)
        handle = None
        with os.fdopen(fd_win, "rb", closefd=True) as fh:
            fd_win = None
            st = os.fstat(fh.fileno())
            yield fh, int(st.st_size)
    finally:
        if handle not in (None, _INVALID_HANDLE_VALUE):
            _kernel32.CloseHandle(handle)
        if fd_win is not None:
            os.close(fd_win)


@contextlib.contextmanager
def open_verified_new_write_stream(target_path: str | Path) -> Iterator[object]:
    """Create a brand-new regular file handle-bound (CREATE_NEW + OPEN_REPARSE_POINT + single-link check)."""
    text = validate_path_syntax(target_path)
    abs_path = Path(os.path.abspath(text))
    if not _IS_WINDOWS:
        o_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(abs_path), o_flags, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as fh:
            yield fh
        return
    handle = _kernel32.CreateFileW(
        str(abs_path),
        _GENERIC_WRITE,
        0,
        None,
        _CREATE_NEW,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == _INVALID_HANDLE_VALUE or handle is None:
        raise PathSecurityError(f"open_write_failed:err={ctypes.get_last_error()}")
    fd_win: int | None = None
    try:
        _inspect_handle(handle, expect_dir=False, check_single_link=True, expected_abs=abs_path)
        fd_win = msvcrt.open_osfhandle(int(handle), os.O_WRONLY)
        handle = None
        with os.fdopen(fd_win, "wb", closefd=True) as fh:
            fd_win = None
            yield fh
    finally:
        if handle not in (None, _INVALID_HANDLE_VALUE):
            _kernel32.CloseHandle(handle)
        if fd_win is not None:
            os.close(fd_win)


def open_verified_read_bytes(
    raw_path: str | Path,
    *,
    allowed_roots: tuple[Path, ...] | None = None,
    max_bytes: int = 16 * 1024 * 1024,
) -> bytes:
    """Open regular file without FILE_SHARE_DELETE, verify handle, transfer to msvcrt fd."""
    text = validate_path_syntax(raw_path)
    abs_path = Path(os.path.abspath(text))
    if allowed_roots is not None:
        final_parent = verify_confined_path(abs_path.parent, allowed_roots, allow_missing_leaf=False, expect_dir=True)
        abs_path = final_parent / abs_path.name
    assert_no_reparse_ancestors(abs_path.parent, allow_missing_leaf=False, check_single_link=False)

    if not _IS_WINDOWS:
        o_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(abs_path), o_flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise PathSecurityError("invalid_posix_file")
            with os.fdopen(fd, "rb", closefd=True) as f:
                fd = -1
                data = f.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise PathSecurityError("file_too_large")
                return data
        finally:
            if fd >= 0:
                os.close(fd)

    handle = _kernel32.CreateFileW(
        str(abs_path),
        _GENERIC_READ,
        _FILE_SHARE_READ,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == _INVALID_HANDLE_VALUE or handle is None:
        raise PathSecurityError(f"open_read_failed:err={ctypes.get_last_error()}")

    fd_win: int | None = None
    try:
        final_str = _inspect_handle(handle, expect_dir=False, check_single_link=True, expected_abs=abs_path)
        if allowed_roots is not None:
            _check_confined(Path(final_str), allowed_roots)
        fd_win = msvcrt.open_osfhandle(int(handle), os.O_RDONLY)
        handle = None
        with os.fdopen(fd_win, "rb", closefd=True) as f:
            fd_win = None
            data = f.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise PathSecurityError("file_too_large")
            return data
    finally:
        if handle not in (None, _INVALID_HANDLE_VALUE):
            _kernel32.CloseHandle(handle)
        if fd_win is not None:
            os.close(fd_win)


def _write_new_bytes(path: Path, payload: bytes, allowed_roots: tuple[Path, ...]) -> Path:
    if not _IS_WINDOWS:
        o_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), o_flags, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        return path
    handle = _kernel32.CreateFileW(
        str(path), _GENERIC_WRITE, 0, None, _CREATE_NEW, _FILE_FLAG_OPEN_REPARSE_POINT, None
    )
    if handle == _INVALID_HANDLE_VALUE or handle is None:
        raise PathSecurityError(f"open_write_failed:err={ctypes.get_last_error()}")
    fd_win: int | None = None
    try:
        final_str = _inspect_handle(handle, expect_dir=False, check_single_link=True, expected_abs=path)
        _check_confined(Path(final_str), allowed_roots)
        fd_win = msvcrt.open_osfhandle(int(handle), os.O_WRONLY)
        handle = None
        with os.fdopen(fd_win, "wb", closefd=True) as f:
            fd_win = None
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        return Path(final_str)
    finally:
        if handle not in (None, _INVALID_HANDLE_VALUE):
            _kernel32.CloseHandle(handle)
        if fd_win is not None:
            os.close(fd_win)


def write_verified_bytes_atomic(
    target_path: str | Path,
    payload: bytes,
    *,
    allowed_roots: tuple[Path, ...],
    create_new_only: bool = False,
) -> Path:
    """Atomic write via CREATE_NEW sibling temp + fsync + os.replace (never truncates in place)."""
    text = validate_path_syntax(target_path)
    abs_target = Path(os.path.abspath(text))
    parent = verify_confined_path(abs_target.parent, allowed_roots, allow_missing_leaf=False, expect_dir=True)
    dest = parent / abs_target.name
    assert_no_reparse_ancestors(dest, allow_missing_leaf=True, check_single_link=True, expect_dir=False)
    if create_new_only:
        return _write_new_bytes(dest, payload, allowed_roots)
    tmp_path = parent / f".{dest.name}.{secrets.token_hex(8)}.tmp"
    dir_handle = None
    if _IS_WINDOWS:
        # Hold parent directory handle WITHOUT FILE_SHARE_DELETE across temp creation and replace
        dir_handle = _kernel32.CreateFileW(
            str(parent),
            0,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if dir_handle == _INVALID_HANDLE_VALUE or dir_handle is None:
            dir_handle = None
            raise PathSecurityError(f"parent_lock_open_failed:err={ctypes.get_last_error()}")
    try:
        if dir_handle is not None:
            _inspect_handle(dir_handle, expect_dir=True, check_single_link=False, expected_abs=parent)
        _write_new_bytes(tmp_path, payload, allowed_roots)
        assert_no_reparse_ancestors(dest, allow_missing_leaf=True, check_single_link=True, expect_dir=False)
        os.replace(tmp_path, dest)
        return dest
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        if dir_handle not in (None, _INVALID_HANDLE_VALUE):
            _kernel32.CloseHandle(dir_handle)


def get_known_local_appdata() -> Path:
    """Resolve LocalAppData via SHGetKnownFolderPath(FOLDERID_LocalAppData), never env."""
    if not _IS_WINDOWS:
        return Path.home() / ".local" / "share"
    out_ptr = wintypes.LPWSTR()
    hr = _shell32.SHGetKnownFolderPath(ctypes.byref(_FOLDERID_LOCAL_APP_DATA), 0, None, ctypes.byref(out_ptr))
    if hr != 0 or not out_ptr.value:
        raise PathSecurityError(f"shgetknownfolderpath_failed:hr={hr}")
    try:
        result = Path(out_ptr.value)
    finally:
        _ole32.CoTaskMemFree(out_ptr)
    assert_no_reparse_ancestors(result, allow_missing_leaf=False, check_single_link=False)
    return result


def get_current_user_sid() -> str:
    if not _IS_WINDOWS:
        return "S-1-0-0"
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise PathSecurityError(f"open_process_token_failed:{ctypes.get_last_error()}")
    try:
        needed = wintypes.DWORD(0)
        _advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(needed))
        buf = ctypes.create_string_buffer(needed.value)
        if not _advapi32.GetTokenInformation(token, _TOKEN_USER, buf, needed, ctypes.byref(needed)):
            raise PathSecurityError(f"get_token_info_failed:{ctypes.get_last_error()}")
        user = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER_STRUCT)).contents
        str_sid = wintypes.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(user.User.Sid, ctypes.byref(str_sid)):
            raise PathSecurityError(f"convert_sid_failed:{ctypes.get_last_error()}")
        try:
            return str(str_sid.value)
        finally:
            _kernel32.LocalFree(str_sid)
    finally:
        _kernel32.CloseHandle(token)


def _apply_protected_dacl(dir_path: Path, sid: str) -> None:
    sddl = f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
    sd_ptr = ctypes.c_void_p()
    sd_size = wintypes.ULONG(0)
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), ctypes.byref(sd_size)
    ):
        raise PathSecurityError(f"sddl_convert_failed:{ctypes.get_last_error()}")
    try:
        dacl_present = wintypes.BOOL()
        dacl_defaulted = wintypes.BOOL()
        dacl_ptr = ctypes.c_void_p()
        if not _advapi32.GetSecurityDescriptorDacl(
            sd_ptr, ctypes.byref(dacl_present), ctypes.byref(dacl_ptr), ctypes.byref(dacl_defaulted)
        ) or not dacl_present.value:
            raise PathSecurityError("sddl_missing_dacl")
        handle = _kernel32.CreateFileW(
            str(dir_path),
            _READ_CONTROL | _WRITE_DAC,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE or handle is None:
            raise PathSecurityError(f"open_acl_dir_failed:err={ctypes.get_last_error()}")
        try:
            _inspect_handle(handle, expect_dir=True, check_single_link=False, expected_abs=dir_path)
            rc = _advapi32.SetSecurityInfo(
                handle, _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                None, None, dacl_ptr, None,
            )
            if rc != 0:
                raise PathSecurityError(f"set_security_info_failed:{rc}")
        finally:
            _kernel32.CloseHandle(handle)
    finally:
        _kernel32.LocalFree(sd_ptr)


def ensure_owner_acl_dir(target_dir: Path) -> Path:
    text = validate_path_syntax(target_dir)
    abs_dir = Path(os.path.abspath(text))
    if not _IS_WINDOWS:
        cur = Path(abs_dir.anchor) if abs_dir.anchor else Path("/")
        for part in abs_dir.parts[1:]:
            cur = cur / part
            if cur.is_symlink():
                raise PathSecurityError("symlink_forbidden")
            if os.path.lexists(cur):
                if not cur.is_dir():
                    raise PathSecurityError("expected_directory")
            else:
                cur.mkdir(mode=0o700)
        os.chmod(abs_dir, 0o700)
        return abs_dir

    sid = get_current_user_sid()
    sddl = f"D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"
    sd_ptr = ctypes.c_void_p()
    sd_size = wintypes.ULONG(0)
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, _SDDL_REVISION_1, ctypes.byref(sd_ptr), ctypes.byref(sd_size)
    ):
        raise PathSecurityError(f"sddl_convert_failed:{ctypes.get_last_error()}")
    sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd_ptr, False)
    try:
        for idx, node in enumerate(_ancestor_chain(abs_dir)):
            if idx == 0:
                continue
            handle = _kernel32.CreateFileW(
                str(node), 0, _FILE_SHARE_READ | _FILE_SHARE_WRITE, None, _OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT, None,
            )
            if handle != _INVALID_HANDLE_VALUE and handle is not None:
                try:
                    _inspect_handle(handle, expect_dir=True, check_single_link=False, expected_abs=node)
                finally:
                    _kernel32.CloseHandle(handle)
                continue
            err = ctypes.get_last_error()
            if err not in (2, 3):
                raise PathSecurityError(f"dir_probe_failed:{node.name}:err={err}")
            if not _kernel32.CreateDirectoryW(str(node), ctypes.byref(sa)):
                cerr = ctypes.get_last_error()
                if cerr != _ERROR_ALREADY_EXISTS:
                    raise PathSecurityError(f"create_dir_failed:{node.name}:err={cerr}")
    finally:
        _kernel32.LocalFree(sd_ptr)
    final_dir = assert_no_reparse_ancestors(abs_dir, allow_missing_leaf=False, check_single_link=False, expect_dir=True)
    _apply_protected_dacl(final_dir, sid)
    return final_dir


def verify_sqlite_sidecars_no_reparse(db_path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        side = Path(f"{db_path}{suffix}")
        if os.path.lexists(side):
            assert_no_reparse_ancestors(side, allow_missing_leaf=False, check_single_link=True, expect_dir=False)


@contextlib.contextmanager
def file_lock(lock_path: Path, *, exclusive: bool = False) -> Iterator[None]:
    """OS-level shared/exclusive lockfile (LockFileEx on Windows, fcntl.flock on POSIX)."""
    text = validate_path_syntax(lock_path)
    abs_lock = Path(os.path.abspath(text))
    assert_no_reparse_ancestors(abs_lock.parent, allow_missing_leaf=False, check_single_link=False, expect_dir=True)
    assert_no_reparse_ancestors(abs_lock, allow_missing_leaf=True, check_single_link=True, expect_dir=False)
    if not _IS_WINDOWS:
        import fcntl  # noqa: PLC0415

        fd = os.open(str(abs_lock), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        return

    handle = _kernel32.CreateFileW(
        str(abs_lock),
        _GENERIC_READ | _GENERIC_WRITE,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        None,
        _OPEN_ALWAYS,
        _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if handle == _INVALID_HANDLE_VALUE or handle is None:
        raise PathSecurityError(f"lock_open_failed:err={ctypes.get_last_error()}")
    ov = _OVERLAPPED()
    flags = _LOCKFILE_EXCLUSIVE_LOCK if exclusive else 0
    locked = False
    try:
        _inspect_handle(handle, expect_dir=False, check_single_link=True, expected_abs=abs_lock)
        if not _kernel32.LockFileEx(handle, flags, 0, 1, 0, ctypes.byref(ov)):
            raise PathSecurityError(f"lock_acquire_failed:err={ctypes.get_last_error()}")
        locked = True
        yield
    finally:
        if locked:
            _kernel32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(ov))
        _kernel32.CloseHandle(handle)
