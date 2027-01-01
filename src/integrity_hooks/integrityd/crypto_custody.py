"""Persistent cryptographic key custody for integrityd.

Seals the daemon's HMAC signing keys and per-user IPC authentication token
using:
- Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` via `ctypes`,
  zero external dependencies, current-user scope with application entropy).
- POSIX `0600` key file with strict permission verification.

Supports key-epoch rotation: new signatures are minted under the active epoch,
while prior retained epochs continue verifying in-flight turns and swarm leases
across daemon/IDE restarts without losing custody state.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

_AESGCM_UNSET = object()
_AESGCM: Any = _AESGCM_UNSET


def _get_aesgcm() -> Any:
    global _AESGCM
    if _AESGCM is _AESGCM_UNSET:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _mod_aesgcm
            _AESGCM = _mod_aesgcm
        except Exception:  # pragma: no cover
            _AESGCM = None
    return _AESGCM

DPAPI_ENTROPY = b"integrityd-custody-v5-workstation"
CRYPTPROTECT_UI_FORBIDDEN = 0x01
KEY_BYTES = 32
DEFAULT_MAX_RETAINED_EPOCHS = 4


class CustodyError(RuntimeError):
    """Raised when persistent key custody cannot be initialized or verified."""


_CANONICAL_ENCODER = json.JSONEncoder(
    ensure_ascii=False,
    sort_keys=True,
    separators=(",", ":"),
    allow_nan=False,
)


def canonical_json(value: Any) -> bytes:
    """Deterministic UTF-8 JSON encoding matching Integrity guardian-json-v1."""
    return _CANONICAL_ENCODER.encode(value).encode("utf-8")


# ---------------------------------------------------------------------------
# Windows DPAPI via ctypes (zero external dependencies)
# ---------------------------------------------------------------------------

if sys.platform == "win32":
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    class _SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Sid", ctypes.c_void_p),
            ("Attributes", wintypes.DWORD),
        ]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _TOKEN_QUERY = 0x0008
    _TokenUser = 1
    _SDDL_REVISION_1 = 1
    _SE_FILE_OBJECT = 1
    _DACL_SECURITY_INFORMATION = 0x00000004
    _PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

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

    _advapi32.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.BOOL),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.BOOL),
    ]
    _advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL

    _advapi32.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _advapi32.SetNamedSecurityInfoW.restype = wintypes.DWORD

    _CACHED_CUSTODY_USER_SID: str | None = None

    def _get_current_user_sid() -> str:
        global _CACHED_CUSTODY_USER_SID
        if _CACHED_CUSTODY_USER_SID is not None:
            return _CACHED_CUSTODY_USER_SID
        htok = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(htok)):
            raise CustodyError(f"OpenProcessToken failed (winerr={ctypes.get_last_error()})")
        try:
            needed = wintypes.DWORD(0)
            _advapi32.GetTokenInformation(htok, _TokenUser, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                raise CustodyError(f"GetTokenInformation size failed (winerr={ctypes.get_last_error()})")
            buf = ctypes.create_string_buffer(needed.value)
            if not _advapi32.GetTokenInformation(htok, _TokenUser, buf, needed.value, ctypes.byref(needed)):
                raise CustodyError(f"GetTokenInformation failed (winerr={ctypes.get_last_error()})")
            tu = ctypes.cast(buf, ctypes.POINTER(_SID_AND_ATTRIBUTES)).contents
            sid_ptr = ctypes.c_void_p()
            if not _advapi32.ConvertSidToStringSidW(tu.Sid, ctypes.byref(sid_ptr)):
                raise CustodyError(f"ConvertSidToStringSidW failed (winerr={ctypes.get_last_error()})")
            try:
                sid = ctypes.wstring_at(sid_ptr.value)
            finally:
                _kernel32.LocalFree(sid_ptr)
            if not sid or not sid.startswith("S-"):
                raise CustodyError(f"Invalid current user SID: {sid!r}")
            _CACHED_CUSTODY_USER_SID = sid
            return sid
        finally:
            _kernel32.CloseHandle(htok)

    def apply_owner_only_ntfs_dacl(path: Path) -> None:
        """Apply a protected owner+SYSTEM-only NTFS DACL to a file or directory."""
        user_sid = _get_current_user_sid()
        if path.is_dir():
            sddl = f"D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)"
        else:
            sddl = f"D:P(A;;FA;;;{user_sid})(A;;FA;;;SY)"
        sd = ctypes.c_void_p()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(sd), None
        ):
            raise CustodyError(f"ConvertStringSecurityDescriptor failed (winerr={ctypes.get_last_error()})")
        try:
            dacl_present = wintypes.BOOL(0)
            dacl_ptr = ctypes.c_void_p()
            dacl_defaulted = wintypes.BOOL(0)
            if not _advapi32.GetSecurityDescriptorDacl(
                sd, ctypes.byref(dacl_present), ctypes.byref(dacl_ptr), ctypes.byref(dacl_defaulted)
            ) or not dacl_present.value:
                raise CustodyError(f"GetSecurityDescriptorDacl failed (winerr={ctypes.get_last_error()})")
            rc = _advapi32.SetNamedSecurityInfoW(
                str(path),
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl_ptr,
                None,
            )
            if rc != 0:
                raise CustodyError(f"SetNamedSecurityInfoW failed on {path} (winerr={rc})")
        finally:
            _kernel32.LocalFree(sd)

    _C_CHAR_PTR = ctypes.POINTER(ctypes.c_char)

    def _make_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array[ctypes.c_char]]:
        buf = ctypes.create_string_buffer(data, len(data))
        blob = _DATA_BLOB(len(data), ctypes.cast(buf, _C_CHAR_PTR))
        return blob, buf

    def dpapi_protect(plaintext: bytes, entropy: bytes = DPAPI_ENTROPY) -> bytes:
        in_blob, _in_buf = _make_blob(plaintext)
        ent_blob, _ent_buf = _make_blob(entropy)
        out_blob = _DATA_BLOB()
        ok = _crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "integrityd-custody",
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise CustodyError(f"CryptProtectData failed (winerr={err})")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                _kernel32.LocalFree(out_blob.pbData)

    def dpapi_unprotect(ciphertext: bytes, entropy: bytes = DPAPI_ENTROPY) -> bytes:
        in_blob, _in_buf = _make_blob(ciphertext)
        ent_blob, _ent_buf = _make_blob(entropy)
        out_blob = _DATA_BLOB()
        desc = wintypes.LPWSTR()
        ok = _crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            ctypes.byref(desc),
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise CustodyError(f"CryptUnprotectData failed (winerr={err})")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                _kernel32.LocalFree(out_blob.pbData)
            if desc:
                _kernel32.LocalFree(desc)

else:
    def apply_owner_only_ntfs_dacl(path: Path) -> None:
        try:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
        except OSError:
            pass

    def dpapi_protect(plaintext: bytes, entropy: bytes = DPAPI_ENTROPY) -> bytes:
        raise CustodyError("Windows DPAPI is unavailable on non-Windows platforms")

    def dpapi_unprotect(ciphertext: bytes, entropy: bytes = DPAPI_ENTROPY) -> bytes:
        raise CustodyError("Windows DPAPI is unavailable on non-Windows platforms")


# ---------------------------------------------------------------------------
# Keyring persistence & epoch rotation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyEpoch:
    epoch: int
    key: bytes
    created_at: float


def _derive_dpapi_entropy(state_dir: Path) -> bytes:
    """Derive per-state-dir DPAPI entropy (optionally mixed with env pepper)."""
    pepper = os.environ.get("INTEGRITYD_DPAPI_PEPPER", "").encode("utf-8")
    norm_dir = str(state_dir.resolve()).lower().encode("utf-8")
    return hashlib.sha256(DPAPI_ENTROPY + b"\x00" + norm_dir + b"\x00" + pepper).digest()


@contextlib.contextmanager
def _custody_file_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process OS file lock guarding keyring bootstrap and rotation."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            deadline = time.monotonic() + 10.0
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise CustodyError(f"Timed out acquiring custody lock {lock_path}")
                    time.sleep(0.01)
            try:
                yield
            finally:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        os.close(fd)


def _atomic_write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    else:
        apply_owner_only_ntfs_dacl(path.parent)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{secrets.token_hex(4)}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if sys.platform != "win32":
            os.chmod(tmp, 0o600)
        else:
            apply_owner_only_ntfs_dacl(tmp)
        os.replace(tmp, path)
        if sys.platform == "win32":
            apply_owner_only_ntfs_dacl(path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class KeyCustody:
    """Persistent daemon HMAC keyring + IPC auth token manager.

    On Windows: the JSON keyring payload is sealed with DPAPI (`CryptProtectData`)
    with state-dir-derived entropy and owner-only NTFS DACLs before being
    persisted to `custody-keyring.dpapi`.
    On POSIX: stored as `0600` file `custody-keyring.json` (verifies no group/other
    bits on load), and `seal_bytes` uses authenticated AES-256-GCM encryption
    under a dedicated non-pruned `seal_key` (fail-closed if AESGCM unavailable).
    """

    def __init__(
        self,
        state_dir: Path | str,
        *,
        max_retained_epochs: int = DEFAULT_MAX_RETAINED_EPOCHS,
        force_posix_file: bool = False,
    ) -> None:
        if sys.platform == "win32" and force_posix_file and os.environ.get("INTEGRITYD_ALLOW_TEST_POSIX_KEYRING") != "1":
            raise CustodyError(
                "force_posix_file=True is forbidden on Windows (DPAPI + NTFS DACL required)"
            )
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            apply_owner_only_ntfs_dacl(self.state_dir)
        self.max_retained_epochs = max(2, int(max_retained_epochs))
        self.use_dpapi = (sys.platform == "win32") and not force_posix_file
        self._dpapi_entropy = _derive_dpapi_entropy(self.state_dir)
        self.keyring_path = self.state_dir / (
            "custody-keyring.dpapi" if self.use_dpapi else "custody-keyring.json"
        )
        self._lock_path = self.state_dir / ".custody-keyring.lock"
        self._lock = threading.RLock()
        self._active_epoch: int = 1
        self._epochs: dict[int, KeyEpoch] = {}
        self._ipc_token: str = ""
        self._daemon_secret_id: str = ""
        self._seal_key: bytes = b""
        self._load_or_init()

    @property
    def backend(self) -> str:
        return "windows-dpapi" if self.use_dpapi else "posix-0600"

    @property
    def active_epoch(self) -> int:
        with self._lock:
            return self._active_epoch

    @property
    def retained_epochs(self) -> list[int]:
        with self._lock:
            return sorted(self._epochs.keys())

    @property
    def ipc_token(self) -> str:
        with self._lock:
            return self._ipc_token

    @property
    def daemon_secret_id(self) -> str:
        with self._lock:
            return self._daemon_secret_id

    def _serialize_keyring(self) -> bytes:
        payload = {
            "schema": "integrityd/custody-keyring/v1",
            "daemon_secret_id": self._daemon_secret_id,
            "active_epoch": self._active_epoch,
            "ipc_token": self._ipc_token,
            "seal_key_b64": base64.b64encode(self._seal_key).decode("ascii"),
            "epochs": {
                str(ep.epoch): {
                    "key_b64": base64.b64encode(ep.key).decode("ascii"),
                    "created_at": ep.created_at,
                }
                for ep in sorted(self._epochs.values(), key=lambda x: x.epoch)
            },
        }
        return canonical_json(payload)

    def _save_locked(self) -> None:
        raw = self._serialize_keyring()
        if self.use_dpapi:
            sealed = dpapi_protect(raw, entropy=self._dpapi_entropy)
            envelope = canonical_json({
                "encoding": "dpapi-v2",
                "blob_b64": base64.b64encode(sealed).decode("ascii"),
            })
            _atomic_write_private(self.keyring_path, envelope)
        else:
            _atomic_write_private(self.keyring_path, raw)

    def _load_or_init(self) -> None:
        with self._lock, _custody_file_lock(self._lock_path):
            if not self.keyring_path.exists():
                now = time.time()
                self._daemon_secret_id = secrets.token_hex(16)
                self._active_epoch = 1
                self._ipc_token = secrets.token_urlsafe(32)
                self._seal_key = secrets.token_bytes(KEY_BYTES)
                self._epochs = {
                    1: KeyEpoch(epoch=1, key=secrets.token_bytes(KEY_BYTES), created_at=now)
                }
                self._save_locked()
                return

            if not self.use_dpapi and sys.platform != "win32":
                mode = stat.S_IMODE(self.keyring_path.stat().st_mode)
                if mode & 0o077:
                    raise CustodyError(
                        f"Keyring file {self.keyring_path} has unsafe permissions {oct(mode)}; expected 0600"
                    )

            raw_bytes = self.keyring_path.read_bytes()
            if self.use_dpapi:
                wrapper = json.loads(raw_bytes.decode("utf-8"))
                encoding = wrapper.get("encoding")
                blob = base64.b64decode(wrapper["blob_b64"])
                if encoding == "dpapi-v2":
                    plaintext = dpapi_unprotect(blob, entropy=self._dpapi_entropy)
                elif encoding == "dpapi-v1":
                    plaintext = dpapi_unprotect(blob, entropy=DPAPI_ENTROPY)
                else:
                    raise CustodyError("Unexpected DPAPI keyring envelope encoding")
                data = json.loads(plaintext.decode("utf-8"))
            else:
                data = json.loads(raw_bytes.decode("utf-8"))

            if data.get("schema") != "integrityd/custody-keyring/v1":
                raise CustodyError("Unsupported keyring schema")

            epochs: dict[int, KeyEpoch] = {}
            for k, v in data.get("epochs", {}).items():
                ep_num = int(k)
                epochs[ep_num] = KeyEpoch(
                    epoch=ep_num,
                    key=base64.b64decode(v["key_b64"]),
                    created_at=float(v["created_at"]),
                )
            active = int(data["active_epoch"])
            if active not in epochs:
                raise CustodyError(f"Active epoch {active} missing from keyring")
            self._daemon_secret_id = str(data["daemon_secret_id"])
            self._active_epoch = active
            self._ipc_token = str(data["ipc_token"])
            self._epochs = epochs
            seal_b64 = data.get("seal_key_b64")
            if isinstance(seal_b64, str) and seal_b64:
                self._seal_key = base64.b64decode(seal_b64)
            else:
                self._seal_key = secrets.token_bytes(KEY_BYTES)
                self._save_locked()

    def rotate_epoch(self) -> int:
        """Mint a new active HMAC key epoch while retaining prior epochs for in-flight verification."""
        with self._lock, _custody_file_lock(self._lock_path):
            new_epoch = self._active_epoch + 1
            self._epochs[new_epoch] = KeyEpoch(
                epoch=new_epoch,
                key=secrets.token_bytes(KEY_BYTES),
                created_at=time.time(),
            )
            self._active_epoch = new_epoch
            # Prune oldest epochs beyond retention window (seal_key is independent and never pruned)
            sorted_eps = sorted(self._epochs.keys())
            while len(sorted_eps) > self.max_retained_epochs:
                drop = sorted_eps.pop(0)
                if drop != self._active_epoch:
                    self._epochs.pop(drop, None)
            self._save_locked()
            return new_epoch

    def sign(self, domain: str, payload: Any, *, epoch: int | None = None) -> tuple[int, str]:
        """Compute HMAC-SHA256 over `(domain, epoch, canonical_json(payload))`."""
        with self._lock:
            ep = self._active_epoch if epoch is None else int(epoch)
            key_entry = self._epochs.get(ep)
            if key_entry is None:
                raise CustodyError(f"Signing key epoch {ep} not found")
            msg = domain.encode("utf-8") + b"\x00" + str(ep).encode("ascii") + b"\x00" + canonical_json(payload)
            sig = hmac.new(key_entry.key, msg, hashlib.sha256).hexdigest()
            return ep, sig

    def verify(self, domain: str, payload: Any, *, epoch: int, signature: str) -> bool:
        """Constant-time verification against any retained key epoch."""
        if not isinstance(signature, str) or len(signature) != 64:
            return False
        with self._lock:
            key_entry = self._epochs.get(int(epoch))
            if key_entry is None:
                return False
            msg = domain.encode("utf-8") + b"\x00" + str(int(epoch)).encode("ascii") + b"\x00" + canonical_json(payload)
            expected = hmac.new(key_entry.key, msg, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, signature)

    def verify_ipc_token(self, token: str | None) -> bool:
        if not isinstance(token, str) or not token:
            return False
        with self._lock:
            return hmac.compare_digest(self._ipc_token, token)

    def seal_bytes(self, plaintext: bytes) -> str:
        """Seal sensitive data (e.g. raw user prompt) at rest with confidentiality + integrity."""
        if self.use_dpapi:
            return "dpapi2:" + base64.b64encode(
                dpapi_protect(plaintext, entropy=self._dpapi_entropy)
            ).decode("ascii")
        aesgcm = _get_aesgcm()
        if aesgcm is None:
            raise CustodyError("AESGCM unavailable; refusing plaintext seal_bytes")
        with self._lock:
            seal_key = self._seal_key
        nonce = secrets.token_bytes(12)
        ct = aesgcm(seal_key).encrypt(nonce, plaintext, b"integrityd-sealed-blob-v1")
        return (
            "aesgcm:v1:"
            + base64.b64encode(nonce).decode("ascii")
            + ":"
            + base64.b64encode(ct).decode("ascii")
        )

    def unseal_bytes(self, sealed: str) -> bytes:
        """Unseal data previously sealed by `seal_bytes`."""
        if sealed.startswith("dpapi2:"):
            return dpapi_unprotect(
                base64.b64decode(sealed[len("dpapi2:"):]),
                entropy=self._dpapi_entropy,
            )
        if sealed.startswith("dpapi:"):
            return dpapi_unprotect(
                base64.b64decode(sealed[len("dpapi:"):]),
                entropy=DPAPI_ENTROPY,
            )
        if sealed.startswith("aesgcm:v1:"):
            aesgcm = _get_aesgcm()
            if aesgcm is None:
                raise CustodyError("AESGCM unavailable; cannot unseal aesgcm blob")
            parts = sealed.split(":", 3)
            if len(parts) != 4:
                raise CustodyError("Malformed aesgcm sealed blob")
            nonce = base64.b64decode(parts[2])
            ct = base64.b64decode(parts[3])
            with self._lock:
                seal_key = self._seal_key
            try:
                return aesgcm(seal_key).decrypt(nonce, ct, b"integrityd-sealed-blob-v1")
            except Exception as exc:
                raise CustodyError("Sealed blob AES-GCM authentication failed") from exc
        if sealed.startswith("posix:"):
            parts = sealed.split(":", 3)
            if len(parts) != 4:
                raise CustodyError("Malformed sealed blob")
            ep = int(parts[1])
            mac = parts[2]
            b64 = parts[3]
            if not self.verify("sealed-blob", {"b64": b64}, epoch=ep, signature=mac):
                raise CustodyError("Sealed blob MAC mismatch")
            return base64.b64decode(b64)
        raise CustodyError("Unknown sealed blob prefix")

    def summary(self) -> dict[str, Any]:
        """Safe metadata summary (never exposes key material or IPC tokens)."""
        with self._lock:
            return {
                "backend": self.backend,
                "keyring_path": str(self.keyring_path),
                "daemon_secret_id": self._daemon_secret_id,
                "active_epoch": self._active_epoch,
                "retained_epochs": sorted(self._epochs.keys()),
            }
