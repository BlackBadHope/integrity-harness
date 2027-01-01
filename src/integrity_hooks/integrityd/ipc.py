"""Local authenticated IPC transport for integrityd.

Supports:
- Windows Named Pipe (`\\\\.\\pipe\\integrityd-<user>`) via Win32 `ctypes`
  (zero external deps, `PIPE_REJECT_REMOTE_CLIENTS` enforced).
- POSIX Unix domain socket (`0600` mode).
- Authenticated localhost TCP (`127.0.0.1:<port>`) fallback & isolated test mode.

Every frame is 4-byte big-endian length-prefixed UTF-8 JSON carrying a per-user
auth token protected at rest by `KeyCustody` (Windows DPAPI / POSIX `0600`) and
verified in constant time on every RPC.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .crypto_custody import KeyCustody, _atomic_write_private, canonical_json

MAX_FRAME_BYTES = 4 * 1024 * 1024  # 4 MiB hard ceiling
DEFAULT_PIPE_MAX_WORKERS = 32
DEFAULT_PIPE_IO_TIMEOUT_S = 30.0
_PIPE_ADDR_RE = re.compile(r"^\\\\\.\\pipe\\integrityd-[A-Za-z0-9._-]+$", re.IGNORECASE)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "[::1]", "localhost"})


class DaemonUnavailableError(RuntimeError):
    """Raised when the local integrityd endpoint cannot be reached."""


class EndpointMacError(DaemonUnavailableError):
    """Raised when daemon-endpoint.json is unsigned or fails cryptographic MAC verification."""


class AuthError(RuntimeError):
    """Raised when IPC client authentication fails."""


_SANITIZE_USER_RE = re.compile(r"[^A-Za-z0-9._-]")
_FRAME_HDR = struct.Struct(">I")


def sanitize_username(user: str | None = None) -> str:
    if not user:
        import getpass
        raw = getpass.getuser() or "user"
    else:
        raw = user
    return _SANITIZE_USER_RE.sub("_", raw)[:48] or "user"


def default_pipe_name(user: str | None = None) -> str:
    return rf"\\.\pipe\integrityd-{sanitize_username(user)}"


def _pack_frame(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    n = len(body)
    if n > MAX_FRAME_BYTES:
        raise ValueError("ipc-frame-too-large")
    return _FRAME_HDR.pack(n) + body


def _recv_exact_sock(sock: Any, n: int) -> bytes:
    chunk = sock.recv(n)
    got = len(chunk)
    if got == n:
        return chunk
    if not chunk:
        raise EOFError("socket-eof")
    buf = bytearray(n)
    buf[:got] = chunk
    recv_into = getattr(sock, "recv_into", None)
    if recv_into is not None:
        mv = memoryview(buf)
        while got < n:
            r = recv_into(mv[got:])
            if not r:
                raise EOFError("socket-eof")
            got += r
    else:
        while got < n:
            part = sock.recv(n - got)
            if not part:
                raise EOFError("socket-eof")
            end = got + len(part)
            buf[got:end] = part
            got = end
    return bytes(buf)


def _read_frame_sock(sock: Any) -> dict[str, Any]:
    hdr = _recv_exact_sock(sock, 4)
    (length,) = _FRAME_HDR.unpack(hdr)
    if length == 0 or length > MAX_FRAME_BYTES:
        raise ValueError(f"invalid-frame-length:{length}")
    body = _recv_exact_sock(sock, length)
    val = json.loads(body)
    if not isinstance(val, dict):
        raise ValueError("frame-not-object")
    return val


# ---------------------------------------------------------------------------
# Windows Named Pipe Server & Client via Win32 ctypes (zero external deps)
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    PIPE_ACCESS_DUPLEX = 0x00000003
    FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
    FILE_FLAG_OVERLAPPED = 0x40000000
    SECURITY_SQOS_PRESENT = 0x00100000
    SECURITY_ANONYMOUS = 0x00000000
    PIPE_TYPE_BYTE = 0x00000000
    PIPE_READMODE_BYTE = 0x00000000
    PIPE_WAIT = 0x00000000
    PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
    PIPE_UNLIMITED_INSTANCES = 255
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    ERROR_ACCESS_DENIED = 5
    ERROR_BROKEN_PIPE = 109
    ERROR_PIPE_CONNECTED = 535
    ERROR_PIPE_BUSY = 231
    ERROR_FILE_NOT_FOUND = 2
    ERROR_IO_PENDING = 997
    WAIT_OBJECT_0 = 0x00000000
    WAIT_TIMEOUT = 0x00000102
    TOKEN_QUERY = 0x0008
    TokenUser = 1
    SDDL_REVISION_1 = 1

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", wintypes.DWORD),
        ]

    _k32.GetCurrentProcess.argtypes = []
    _k32.GetCurrentProcess.restype = wintypes.HANDLE

    _k32.LocalFree.argtypes = [ctypes.c_void_p]
    _k32.LocalFree.restype = ctypes.c_void_p

    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL

    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL

    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _CACHED_USER_SID: str | None = None

    def _current_user_sid() -> str:
        """Resolve and cache the current process TokenUser SID (e.g. S-1-5-21-...)."""
        global _CACHED_USER_SID
        if _CACHED_USER_SID is not None:
            return _CACHED_USER_SID
        htok = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(_k32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(htok)):
            winerr = ctypes.get_last_error()
            raise OSError(None, f"OpenProcessToken failed (winerr={winerr})", None, winerr)
        try:
            needed = wintypes.DWORD(0)
            _advapi32.GetTokenInformation(htok, TokenUser, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                winerr = ctypes.get_last_error()
                raise OSError(None, f"GetTokenInformation size query failed (winerr={winerr})", None, winerr)
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(htok, TokenUser, buf, needed.value, ctypes.byref(needed)):
                winerr = ctypes.get_last_error()
                raise OSError(None, f"GetTokenInformation failed (winerr={winerr})", None, winerr)
            tu = ctypes.cast(buf, ctypes.POINTER(_SID_AND_ATTRIBUTES)).contents
            sid_ptr = ctypes.c_void_p()
            if not _advapi32.ConvertSidToStringSidW(tu.Sid, ctypes.byref(sid_ptr)):
                winerr = ctypes.get_last_error()
                raise OSError(None, f"ConvertSidToStringSidW failed (winerr={winerr})", None, winerr)
            try:
                sid = ctypes.wstring_at(sid_ptr.value)
            finally:
                _k32.LocalFree(sid_ptr)
            if not sid or not sid.startswith("S-"):
                raise OSError(f"Invalid current user SID: {sid!r}")
            _CACHED_USER_SID = sid
            return sid
        finally:
            _k32.CloseHandle(htok)

    def _build_owner_only_pipe_sd() -> ctypes.c_void_p:
        """Build a protected DACL granting Generic All ONLY to current user SID and LocalSystem."""
        user_sid = _current_user_sid()
        sddl = f"D:P(A;;GA;;;{user_sid})(A;;GA;;;SY)"
        sd = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            ctypes.byref(sd),
            None,
        ):
            winerr = ctypes.get_last_error()
            raise OSError(
                None,
                f"ConvertStringSecurityDescriptorToSecurityDescriptorW failed (winerr={winerr})",
                None,
                winerr,
            )
        return sd

    _k32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    _k32.CreateNamedPipeW.restype = wintypes.HANDLE

    _k32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    _k32.ConnectNamedPipe.restype = wintypes.BOOL

    _k32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    _k32.DisconnectNamedPipe.restype = wintypes.BOOL

    _k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _k32.FlushFileBuffers.restype = wintypes.BOOL

    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL

    _k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _k32.CreateFileW.restype = wintypes.HANDLE

    _k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    _k32.WaitNamedPipeW.restype = wintypes.BOOL

    _k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _k32.ReadFile.restype = wintypes.BOOL

    _k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _k32.WriteFile.restype = wintypes.BOOL

    _k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    _k32.CreateEventW.restype = wintypes.HANDLE

    _k32.ResetEvent.argtypes = [wintypes.HANDLE]
    _k32.ResetEvent.restype = wintypes.BOOL

    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD

    _k32.GetOverlappedResult.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    ]
    _k32.GetOverlappedResult.restype = wintypes.BOOL

    _k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    _k32.CancelIoEx.restype = wintypes.BOOL

    def _pipe_wait_overlapped(handle: int, ov: _OVERLAPPED, timeout_s: float) -> int:
        timeout_ms = max(1, int(timeout_s * 1000))
        wait_res = _k32.WaitForSingleObject(ov.hEvent, timeout_ms)
        if wait_res == WAIT_TIMEOUT:
            _k32.CancelIoEx(handle, ctypes.byref(ov))
            transferred = wintypes.DWORD(0)
            _k32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), True)
            raise TimeoutError(f"pipe-io-timeout:{timeout_s:.2f}s")
        if wait_res != WAIT_OBJECT_0:
            raise OSError(f"pipe-wait-failed:{ctypes.get_last_error()}")
        transferred = wintypes.DWORD(0)
        if not _k32.GetOverlappedResult(handle, ctypes.byref(ov), ctypes.byref(transferred), False):
            err = ctypes.get_last_error()
            if err == ERROR_BROKEN_PIPE:
                raise EOFError("pipe-eof")
            raise OSError(f"pipe-overlapped-failed:{err}")
        return int(transferred.value)

    def _pipe_read_exact(handle: int, n: int, *, timeout_s: float = DEFAULT_PIPE_IO_TIMEOUT_S) -> bytes:
        out = bytearray()
        deadline = time.monotonic() + float(timeout_s)
        ev = _k32.CreateEventW(None, True, False, None)
        if not ev:
            raise OSError(f"CreateEventW failed:{ctypes.get_last_error()}")
        try:
            while len(out) < n:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"pipe-read-timeout:{timeout_s:.2f}s")
                need = n - len(out)
                buf = ctypes.create_string_buffer(need)
                read_cnt = wintypes.DWORD(0)
                ov = _OVERLAPPED()
                ov.hEvent = ev
                _k32.ResetEvent(ev)
                ok = _k32.ReadFile(handle, buf, need, ctypes.byref(read_cnt), ctypes.byref(ov))
                if ok:
                    got = int(read_cnt.value)
                else:
                    err = ctypes.get_last_error()
                    if err == ERROR_IO_PENDING:
                        got = _pipe_wait_overlapped(handle, ov, remaining)
                    elif err == ERROR_BROKEN_PIPE:
                        raise EOFError("pipe-eof")
                    else:
                        raise OSError(f"pipe-read-failed:{err}")
                if got == 0:
                    raise EOFError("pipe-eof")
                out.extend(buf.raw[:got])
            return bytes(out)
        finally:
            _k32.CloseHandle(ev)

    def _pipe_write_all(handle: int, data: bytes, *, timeout_s: float = DEFAULT_PIPE_IO_TIMEOUT_S) -> None:
        view = memoryview(data)
        total = 0
        deadline = time.monotonic() + float(timeout_s)
        ev = _k32.CreateEventW(None, True, False, None)
        if not ev:
            raise OSError(f"CreateEventW failed:{ctypes.get_last_error()}")
        try:
            while total < len(data):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"pipe-write-timeout:{timeout_s:.2f}s")
                chunk = bytes(view[total:])
                written = wintypes.DWORD(0)
                ov = _OVERLAPPED()
                ov.hEvent = ev
                _k32.ResetEvent(ev)
                ok = _k32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), ctypes.byref(ov))
                if ok:
                    sent = int(written.value)
                else:
                    err = ctypes.get_last_error()
                    if err == ERROR_IO_PENDING:
                        sent = _pipe_wait_overlapped(handle, ov, remaining)
                    else:
                        raise OSError(f"pipe-write-failed:{err}")
                if sent == 0:
                    raise OSError("pipe-write-zero")
                total += sent
        finally:
            _k32.CloseHandle(ev)

    def _pipe_read_frame(handle: int, *, timeout_s: float = DEFAULT_PIPE_IO_TIMEOUT_S) -> dict[str, Any]:
        deadline = time.monotonic() + float(timeout_s)
        hdr = _pipe_read_exact(handle, 4, timeout_s=max(0.05, deadline - time.monotonic()))
        (length,) = struct.unpack(">I", hdr)
        if length == 0 or length > MAX_FRAME_BYTES:
            raise ValueError(f"invalid-frame-length:{length}")
        body = _pipe_read_exact(handle, length, timeout_s=max(0.05, deadline - time.monotonic()))
        val = json.loads(body.decode("utf-8"))
        if not isinstance(val, dict):
            raise ValueError("frame-not-object")
        return val

    class WindowsNamedPipeServer:
        """Multi-threaded Windows Named Pipe IPC server with bounded concurrency & I/O timeouts."""

        def __init__(
            self,
            pipe_name: str,
            handler: Callable[[dict[str, Any]], dict[str, Any]],
            *,
            max_workers: int = DEFAULT_PIPE_MAX_WORKERS,
            io_timeout_s: float = DEFAULT_PIPE_IO_TIMEOUT_S,
        ) -> None:
            self.pipe_name = pipe_name
            self.handler = handler
            self.max_workers = max(1, int(max_workers))
            self.io_timeout_s = max(0.5, float(io_timeout_s))
            self._stop = threading.Event()
            self._ready = threading.Event()
            self._thread: threading.Thread | None = None
            import concurrent.futures
            self._pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=self.max_workers,
                thread_name_prefix="integrityd-pipe-worker",
            )
            self._inflight = threading.BoundedSemaphore(self.max_workers)

        def start(self) -> None:
            # Synchronously claim the FIRST pipe instance with FILE_FLAG_FIRST_PIPE_INSTANCE
            # and explicit owner-only DACL so pipe-squatting / duplicate-server conflicts fail
            # immediately with ERROR_ACCESS_DENIED before spawning the accept loop.
            first_handle = self._create_instance(first=True)
            self._thread = threading.Thread(
                target=self._serve_loop,
                args=(first_handle,),
                name=f"integrityd-pipe-{os.getpid()}",
                daemon=True,
            )
            self._thread.start()
            self._ready.wait(timeout=3.0)

        def _create_instance(self, *, first: bool = False) -> int:
            sd = _build_owner_only_pipe_sd()
            try:
                sa = SECURITY_ATTRIBUTES(
                    nLength=ctypes.sizeof(SECURITY_ATTRIBUTES),
                    lpSecurityDescriptor=sd.value,
                    bInheritHandle=False,
                )
                open_mode = (
                    PIPE_ACCESS_DUPLEX
                    | FILE_FLAG_OVERLAPPED
                    | (FILE_FLAG_FIRST_PIPE_INSTANCE if first else 0)
                )
                max_instances = min(PIPE_UNLIMITED_INSTANCES, self.max_workers + 4)
                handle = _k32.CreateNamedPipeW(
                    self.pipe_name,
                    open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    max_instances,
                    65536,
                    65536,
                    5000,
                    ctypes.byref(sa),
                )
                winerr = ctypes.get_last_error()
            finally:
                _k32.LocalFree(sd)
            if handle == INVALID_HANDLE_VALUE:
                raise OSError(None, f"CreateNamedPipeW failed (winerr={winerr})", None, winerr)
            return handle

        def _handle_client(self, handle: int) -> None:
            try:
                req = _pipe_read_frame(handle, timeout_s=self.io_timeout_s)
                resp = self.handler(req)
                _pipe_write_all(handle, _pack_frame(resp), timeout_s=self.io_timeout_s)
                _k32.FlushFileBuffers(handle)
            except (EOFError, TimeoutError):
                pass
            except Exception as exc:
                try:
                    err = {"ok": False, "error_code": "ipc-handler-error", "error": str(exc)}
                    _pipe_write_all(handle, _pack_frame(err), timeout_s=min(2.0, self.io_timeout_s))
                    _k32.FlushFileBuffers(handle)
                except Exception:
                    pass
            finally:
                try:
                    _k32.DisconnectNamedPipe(handle)
                finally:
                    _k32.CloseHandle(handle)
                    self._inflight.release()

        def _serve_loop(self, first_handle: int) -> None:
            handle = first_handle
            ev = _k32.CreateEventW(None, True, False, None)
            self._ready.set()
            try:
                while not self._stop.is_set():
                    ov = _OVERLAPPED()
                    ov.hEvent = ev
                    _k32.ResetEvent(ev)
                    ok = _k32.ConnectNamedPipe(handle, ctypes.byref(ov))
                    connected = bool(ok)
                    if not connected:
                        err = ctypes.get_last_error()
                        if err == ERROR_PIPE_CONNECTED:
                            connected = True
                        elif err == ERROR_IO_PENDING:
                            while not self._stop.is_set():
                                wait_res = _k32.WaitForSingleObject(ev, 200)
                                if wait_res == WAIT_OBJECT_0:
                                    transferred = wintypes.DWORD(0)
                                    connected = bool(
                                        _k32.GetOverlappedResult(
                                            handle, ctypes.byref(ov), ctypes.byref(transferred), False
                                        )
                                    )
                                    break
                                if wait_res != WAIT_TIMEOUT:
                                    break
                            if self._stop.is_set() and not connected:
                                _k32.CancelIoEx(handle, ctypes.byref(ov))
                                break
                        else:
                            if self._stop.is_set():
                                break
                            next_handle = self._create_instance(first=False)
                            _k32.CloseHandle(handle)
                            handle = next_handle
                            continue
                    if not connected:
                        if self._stop.is_set():
                            break
                        next_handle = self._create_instance(first=False)
                        _k32.CloseHandle(handle)
                        handle = next_handle
                        continue
                    if self._stop.is_set():
                        _k32.DisconnectNamedPipe(handle)
                        break
                    # Create the next listening instance BEFORE handing off `handle` to a worker
                    # so the open pipe instance count never drops to 0 while the server is active
                    # (blocks mid-run pipe-squatting and avoids client ERROR_FILE_NOT_FOUND).
                    next_handle = self._create_instance(first=False)
                    client_handle = handle
                    handle = next_handle
                    if not self._inflight.acquire(timeout=0.5):
                        try:
                            _k32.DisconnectNamedPipe(client_handle)
                        finally:
                            _k32.CloseHandle(client_handle)
                        continue
                    try:
                        self._pool.submit(self._handle_client, client_handle)
                    except RuntimeError:
                        self._inflight.release()
                        try:
                            _k32.DisconnectNamedPipe(client_handle)
                        finally:
                            _k32.CloseHandle(client_handle)
                        break
            except OSError:
                pass
            finally:
                if ev:
                    _k32.CloseHandle(ev)
                if handle != INVALID_HANDLE_VALUE:
                    _k32.CloseHandle(handle)

        def stop(self) -> None:
            self._stop.set()
            # Wake blocked ConnectNamedPipe with an anonymous dummy client open+close
            deadline = time.monotonic() + 2.0
            while self._thread is not None and self._thread.is_alive() and time.monotonic() < deadline:
                try:
                    h = _k32.CreateFileW(
                        self.pipe_name,
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        None,
                        OPEN_EXISTING,
                        SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                        None,
                    )
                    if h != INVALID_HANDLE_VALUE:
                        _k32.CloseHandle(h)
                        break
                    err = ctypes.get_last_error()
                    if err == ERROR_PIPE_BUSY:
                        _k32.WaitNamedPipeW(self.pipe_name, 100)
                        continue
                    break
                except Exception:
                    break
            if self._thread is not None:
                self._thread.join(timeout=3.0)
            self._pool.shutdown(wait=True, cancel_futures=True)

    def _win_pipe_rpc(pipe_name: str, request: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        validate_endpoint_address("pipe", pipe_name)
        deadline = time.monotonic() + float(timeout_s)
        handle = INVALID_HANDLE_VALUE
        while True:
            handle = _k32.CreateFileW(
                pipe_name,
                GENERIC_READ | GENERIC_WRITE,
                0,
                None,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS | FILE_FLAG_OVERLAPPED,
                None,
            )
            if handle != INVALID_HANDLE_VALUE:
                break
            err = ctypes.get_last_error()
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise DaemonUnavailableError(f"Named pipe {pipe_name} unavailable (winerr={err})")
            if err == ERROR_PIPE_BUSY:
                _k32.WaitNamedPipeW(pipe_name, min(remaining_ms, 500))
                continue
            if err == ERROR_FILE_NOT_FOUND:
                raise DaemonUnavailableError(f"Named pipe {pipe_name} not listening")
            raise DaemonUnavailableError(f"Named pipe open failed (winerr={err})")
        try:
            rem_w = max(0.05, deadline - time.monotonic())
            _pipe_write_all(handle, _pack_frame(request), timeout_s=rem_w)
            rem_r = max(0.05, deadline - time.monotonic())
            return _pipe_read_frame(handle, timeout_s=rem_r)
        except Exception as exc:
            raise DaemonUnavailableError(f"Named pipe RPC failed: {exc}") from exc
        finally:
            _k32.CloseHandle(handle)


# ---------------------------------------------------------------------------
# Authenticated Localhost TCP Server (all platforms) & Unix Socket (POSIX)
# ---------------------------------------------------------------------------

class AuthenticatedTCPServer:
    """Multi-threaded loopback TCP IPC server (`127.0.0.1:<port>`)."""

    def __init__(
        self,
        host: str,
        port: int,
        handler: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError(f"AuthenticatedTCPServer requires loopback host, got {host!r}")
        self.host = host
        self.port = int(port)
        self._rpc_handler = handler
        self._server: Any = None
        self._thread: threading.Thread | None = None

    @property
    def bound_address(self) -> str:
        if self._server is None:
            return f"{self.host}:{self.port}"
        addr, port = self._server.server_address[:2]
        return f"{addr}:{port}"

    def start(self) -> None:
        import socketserver
        rpc_handler = self._rpc_handler

        class _ReqHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    self.request.settimeout(30.0)
                    req = _read_frame_sock(self.request)
                    resp = rpc_handler(req)
                    self.request.sendall(_pack_frame(resp))
                except EOFError:
                    return
                except Exception as exc:
                    try:
                        err = {"ok": False, "error_code": "ipc-handler-error", "error": str(exc)}
                        self.request.sendall(_pack_frame(err))
                    except Exception:
                        pass

        class _ThreadingServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self._server = _ThreadingServer((self.host, self.port), _ReqHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name=f"integrityd-tcp-{self.port}",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None


class UnixSocketServer:
    """POSIX Unix domain socket IPC server (`0600` permissions)."""

    def __init__(self, socket_path: Path | str, handler: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        self.socket_path = Path(socket_path)
        self._rpc_handler = handler
        self._server: Any = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        import socketserver
        if not hasattr(socketserver, "ThreadingUnixStreamServer"):
            raise OSError("Unix domain sockets not supported on this platform")
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        self.socket_path.unlink(missing_ok=True)
        rpc_handler = self._rpc_handler

        class _ReqHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    self.request.settimeout(30.0)
                    req = _read_frame_sock(self.request)
                    resp = rpc_handler(req)
                    self.request.sendall(_pack_frame(resp))
                except EOFError:
                    return
                except Exception as exc:
                    try:
                        err = {"ok": False, "error_code": "ipc-handler-error", "error": str(exc)}
                        self.request.sendall(_pack_frame(err))
                    except Exception:
                        pass

        class _UnixSrv(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True

        old_umask = os.umask(0o177)
        try:
            self._server = _UnixSrv(str(self.socket_path), _ReqHandler)
            os.chmod(self.socket_path, 0o600)
        finally:
            os.umask(old_umask)
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.1},
            name="integrityd-unix",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        try:
            self.socket_path.unlink(missing_ok=True)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Endpoint Discovery & Authenticated Client
# ---------------------------------------------------------------------------

def validate_endpoint_address(
    transport: str,
    address: str,
    *,
    state_dir: Path | None = None,
) -> None:
    """Strictly validate IPC endpoint transport & address to block UNC/remote token exfiltration."""
    if not isinstance(address, str) or not address.strip():
        raise DaemonUnavailableError("Empty IPC endpoint address")
    if transport == "pipe":
        if not _PIPE_ADDR_RE.fullmatch(address):
            raise DaemonUnavailableError(
                f"Refusing non-local or invalid named pipe address: {address!r}"
            )
    elif transport == "tcp":
        if ":" not in address:
            raise DaemonUnavailableError(f"Invalid TCP endpoint address: {address!r}")
        host, port_s = address.rsplit(":", 1)
        if host not in _LOOPBACK_HOSTS:
            raise DaemonUnavailableError(
                f"Refusing non-loopback TCP endpoint host: {host!r}"
            )
        try:
            port = int(port_s)
        except ValueError as exc:
            raise DaemonUnavailableError(f"Invalid TCP port: {port_s!r}") from exc
        if port < 1 or port > 65535:
            raise DaemonUnavailableError(f"Out-of-range TCP port: {port}")
    elif transport == "unix":
        sock_path = Path(address).resolve()
        if state_dir is not None:
            sd_resolved = Path(state_dir).resolve()
            if not sock_path.is_relative_to(sd_resolved):
                raise DaemonUnavailableError(
                    f"Refusing Unix socket outside state_dir: {sock_path}"
                )
        if sys.platform != "win32" and sock_path.exists():
            st = sock_path.stat()
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise DaemonUnavailableError(
                    f"Refusing Unix socket owned by foreign UID {st.st_uid}"
                )
    else:
        raise DaemonUnavailableError(f"Unsupported IPC transport: {transport!r}")


def write_endpoint_descriptor(
    state_dir: Path,
    *,
    transport: str,
    address: str,
    protocol_version: str,
    custody: KeyCustody | None = None,
) -> Path:
    """Persist signed, owner-only endpoint metadata (never writes auth token in plaintext!)."""
    validate_endpoint_address(transport, address, state_dir=state_dir)
    path = state_dir / "daemon-endpoint.json"
    body: dict[str, Any] = {
        "transport": transport,
        "address": address,
        "pid": os.getpid(),
        "protocol_version": protocol_version,
        "started_at": time.time(),
    }
    doc = dict(body)
    if custody is not None:
        ep, sig = custody.sign("endpoint-descriptor", body)
        doc["mac_epoch"] = ep
        doc["mac"] = sig
    _atomic_write_private(path, canonical_json(doc))
    return path


def load_endpoint_descriptor(
    state_dir: Path | str,
    *,
    custody: KeyCustody | None = None,
) -> dict[str, Any]:
    sd = Path(state_dir)
    path = sd / "daemon-endpoint.json"
    if not path.exists():
        raise DaemonUnavailableError(f"Daemon endpoint descriptor missing: {path}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise DaemonUnavailableError("Malformed daemon endpoint descriptor")
    if custody is not None:
        mac_epoch = doc.get("mac_epoch")
        mac = doc.get("mac")
        if mac_epoch is None or not isinstance(mac, str):
            raise EndpointMacError("Endpoint descriptor missing cryptographic MAC")
        body = {k: v for k, v in doc.items() if k not in {"mac_epoch", "mac"}}
        if not custody.verify("endpoint-descriptor", body, epoch=int(mac_epoch), signature=mac):
            raise EndpointMacError("Endpoint descriptor MAC verification failed")
    validate_endpoint_address(
        str(doc.get("transport") or ""),
        str(doc.get("address") or ""),
        state_dir=sd,
    )
    return doc


class IntegritydClient:
    """Thin authenticated RPC client used by all vendor shims."""

    def __init__(
        self,
        *,
        transport: str,
        address: str,
        auth_token: str,
        timeout_s: float = 10.0,
        state_dir: Path | None = None,
    ) -> None:
        validate_endpoint_address(transport, address, state_dir=state_dir)
        self.transport = transport
        self.address = address
        self._auth_token = auth_token
        self.timeout_s = float(timeout_s)
        self._state_dir = state_dir

    @classmethod
    def from_state_dir(
        cls,
        state_dir: Path | str,
        *,
        timeout_s: float = 10.0,
        force_posix_file: bool = False,
    ) -> "IntegritydClient":
        sd = Path(state_dir)
        custody = KeyCustody(sd, force_posix_file=force_posix_file)
        ep = load_endpoint_descriptor(sd, custody=custody)
        return cls(
            transport=str(ep["transport"]),
            address=str(ep["address"]),
            auth_token=custody.ipc_token,
            timeout_s=timeout_s,
            state_dir=sd,
        )

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        validate_endpoint_address(self.transport, self.address, state_dir=self._state_dir)
        req = {
            "method": method,
            "params": dict(params or {}),
            "auth_token": self._auth_token,
        }
        if self.transport == "pipe":
            if sys.platform != "win32":
                raise DaemonUnavailableError("Named pipe client requires Windows")
            resp = _win_pipe_rpc(self.address, req, self.timeout_s)
        elif self.transport == "tcp":
            import socket
            host, port_s = self.address.rsplit(":", 1)
            try:
                with socket.create_connection((host, int(port_s)), timeout=self.timeout_s) as sock:
                    sock.settimeout(self.timeout_s)
                    sock.sendall(_pack_frame(req))
                    resp = _read_frame_sock(sock)
            except Exception as exc:
                raise DaemonUnavailableError(f"TCP RPC to {self.address} failed: {exc}") from exc
        elif self.transport == "unix":
            import socket
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    sock.settimeout(self.timeout_s)
                    sock.connect(self.address)
                    sock.sendall(_pack_frame(req))
                    resp = _read_frame_sock(sock)
            except Exception as exc:
                raise DaemonUnavailableError(f"Unix RPC to {self.address} failed: {exc}") from exc
        else:
            raise DaemonUnavailableError(f"Unknown transport: {self.transport}")

        if not resp.get("ok"):
            code = str(resp.get("error_code") or "daemon-error")
            msg = str(resp.get("error") or code)
            if code == "auth-failed":
                raise AuthError(msg)
            raise RuntimeError(f"{code}: {msg}")
        return dict(resp.get("result") or {})
