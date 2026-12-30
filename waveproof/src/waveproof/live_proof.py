"""Isolated LIVE_PROOF verifier with OS sandbox isolation, anti-tampering lock, and ProofReceipt integrity."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Mapping


class SandboxUnavailableError(RuntimeError):
    """Raised when an OS sandbox backend is required but unavailable on the host."""


@dataclass(frozen=True)
class SandboxConfig:
    """Resource and isolation limits enforced inside the OS sandbox."""

    backend: str = "auto"  # "auto", "bwrap", "unshare", "none"
    cpu_limit_s: int = 10
    memory_limit_mb: int = 512
    max_procs: int = 64
    max_fsize_mb: int = 32

    def __post_init__(self) -> None:
        if self.backend not in ("auto", "bwrap", "unshare", "none"):
            raise ValueError(f"Unsupported sandbox backend: {self.backend!r}")
        if self.cpu_limit_s < 1:
            raise ValueError("cpu_limit_s must be >= 1")
        if self.memory_limit_mb < 64:
            raise ValueError("memory_limit_mb must be >= 64")
        if self.max_procs < 4:
            raise ValueError("max_procs must be >= 4")
        if self.max_fsize_mb < 1:
            raise ValueError("max_fsize_mb must be >= 1")


_SANDBOX_PROBE_CACHE: dict[tuple[str, str], str | None] = {}

_UNSHARE_WRAPPER_SCRIPT = r"""
set -eu
NEWROOT="$1"
WORK="$2"
EXTRA_RO="$3"
shift 3
mount --make-rprivate /
mount -t tmpfs -o size=64m tmpfs "$NEWROOT"
mkdir -p "$NEWROOT/work" "$NEWROOT/tmp" "$NEWROOT/var/tmp" "$NEWROOT/proc" "$NEWROOT/dev" "$NEWROOT/oldroot"
for dir in usr lib lib64 bin sbin etc opt; do
    if [ -L "/$dir" ]; then
        ln -s "$(readlink "/$dir")" "$NEWROOT/$dir"
    elif [ -d "/$dir" ]; then
        mkdir -p "$NEWROOT/$dir"
        mount --rbind "/$dir" "$NEWROOT/$dir"
        mount -o remount,ro,rbind "$NEWROOT/$dir" 2>/dev/null || mount -o remount,ro,bind "$NEWROOT/$dir" 2>/dev/null || true
    fi
done
if [ -n "$EXTRA_RO" ] && [ -d "$EXTRA_RO" ]; then
    mkdir -p "$NEWROOT$EXTRA_RO"
    mount --rbind "$EXTRA_RO" "$NEWROOT$EXTRA_RO"
    mount -o remount,ro,rbind "$NEWROOT$EXTRA_RO" 2>/dev/null || mount -o remount,ro,bind "$NEWROOT$EXTRA_RO" 2>/dev/null || true
fi
mount --bind "$WORK" "$NEWROOT/work"
mount -t proc proc "$NEWROOT/proc" 2>/dev/null || true
for dev in null zero urandom random; do
    if [ -e "/dev/$dev" ]; then
        touch "$NEWROOT/dev/$dev"
        mount --bind "/dev/$dev" "$NEWROOT/dev/$dev"
    fi
done
chmod 0555 "$NEWROOT/tmp" "$NEWROOT/var/tmp"
cd "$NEWROOT"
pivot_root . oldroot
umount -l /oldroot
rmdir /oldroot
mount -t tmpfs -o remount,ro tmpfs /
cd /work
exec "$@"
"""


def _extra_ro_prefix_for_python() -> str:
    """Return a top-level prefix outside standard system dirs if sys.executable lives in a custom venv/tree."""
    exe = Path(sys.executable).resolve()
    parts = exe.parts
    if len(parts) < 3:
        return ""
    top = parts[1]
    if top in ("usr", "lib", "lib64", "bin", "sbin", "etc", "opt"):
        return ""
    # Bind only the executable's venv/installation ancestor (up to 3 levels) read-only.
    return str(exe.parent.parent)


def _build_bwrap_cmd(
    work_dir: Path,
    empty_dir: Path,
    inner_cmd: list[str],
    extra_ro_binds: list[tuple[Path, str]] | None = None,
) -> list[str]:
    cmd = [
        "bwrap",
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-net",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        str(empty_dir),
        "/tmp",
    ]
    for host_path in ("/var/tmp", "/dev/shm", "/run"):
        if os.path.isdir(host_path):
            cmd.extend(["--ro-bind", str(empty_dir), host_path])
    cmd.extend(["--bind", str(work_dir), "/work"])
    for host_src, sandbox_dst in extra_ro_binds or []:
        cmd.extend(["--ro-bind", str(host_src), sandbox_dst])
    cmd.extend(["--chdir", "/work", "--"])
    cmd.extend(inner_cmd)
    return cmd


def _build_unshare_cmd(
    newroot_dir: Path,
    work_dir: Path,
    inner_cmd: list[str],
) -> list[str]:
    return [
        "unshare",
        "--user",
        "--map-root-user",
        "--mount",
        "--net",
        "--pid",
        "--fork",
        "sh",
        "-c",
        _UNSHARE_WRAPPER_SCRIPT,
        "sh",
        str(newroot_dir),
        str(work_dir),
        _extra_ro_prefix_for_python(),
        *inner_cmd,
    ]


def _sandbox_drop_privs_kwargs(tmp_root: Path, work_dir: Path, *ro_dirs: Path) -> dict[str, object]:
    """If running as host root (uid=0), drop to unprivileged nobody (65534) so RLIMIT_NPROC is kernel-enforced."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return {}
    nobody = 65534
    os.chmod(tmp_root, 0o755)
    for d in ro_dirs:
        os.chmod(d, 0o755)
    os.chown(work_dir, nobody, nobody)
    os.chmod(work_dir, 0o755)
    for dirpath, dirnames, filenames in os.walk(work_dir):
        os.chown(dirpath, nobody, nobody)
        for name in dirnames:
            os.chown(os.path.join(dirpath, name), nobody, nobody)
        for name in filenames:
            p = os.path.join(dirpath, name)
            if not os.path.islink(p):
                os.chown(p, nobody, nobody)
    return {"user": nobody, "group": nobody, "extra_groups": []}


def _probe_bwrap() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="waveproof_probe_") as tmp:
            base = Path(tmp)
            work = base / "work"
            empty = base / "empty"
            work.mkdir()
            empty.mkdir()
            drop_kw = _sandbox_drop_privs_kwargs(base, work, empty)
            cmd = _build_bwrap_cmd(work, empty, [sys.executable, "-I", "-c", "print('OK')"])
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False, **drop_kw)
            return proc.returncode == 0 and "OK" in proc.stdout
    except (OSError, subprocess.SubprocessError):
        return False


def _probe_unshare() -> bool:
    if not (shutil.which("unshare") and shutil.which("mount") and shutil.which("pivot_root")):
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="waveproof_probe_") as tmp:
            base = Path(tmp)
            work = base / "work"
            newroot = base / "newroot"
            work.mkdir()
            newroot.mkdir()
            drop_kw = _sandbox_drop_privs_kwargs(base, work, newroot)
            cmd = _build_unshare_cmd(newroot, work, [sys.executable, "-I", "-c", "print('OK')"])
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False, **drop_kw)
            return proc.returncode == 0 and "OK" in proc.stdout
    except (OSError, subprocess.SubprocessError):
        return False


def detect_sandbox_backend(preferred: str = "auto") -> str | None:
    """Detect and actively probe a working OS sandbox backend ('bwrap' or 'unshare'), or return None."""
    if preferred == "none":
        return None
    if preferred not in ("auto", "bwrap", "unshare"):
        raise ValueError(f"Unsupported sandbox backend: {preferred!r}")
    if not sys.platform.startswith("linux"):
        return None

    cache_key = (preferred, sys.executable)
    if cache_key in _SANDBOX_PROBE_CACHE:
        return _SANDBOX_PROBE_CACHE[cache_key]

    result: str | None = None
    if preferred == "bwrap":
        result = "bwrap" if _probe_bwrap() else None
    elif preferred == "unshare":
        result = "unshare" if _probe_unshare() else None
    else:
        if _probe_bwrap():
            result = "bwrap"
        elif _probe_unshare():
            result = "unshare"

    _SANDBOX_PROBE_CACHE[cache_key] = result
    return result


_ISOLATED_RUNNER_CODE = (
    "import os, resource, sys, unittest; "
    "root = sys.argv[1]; "
    "cpu_s = int(sys.argv[2]); "
    "mem_b = int(sys.argv[3]); "
    "nproc = int(sys.argv[4]); "
    "fsize_b = int(sys.argv[5]); "
    "resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s)); "
    "resource.setrlimit(resource.RLIMIT_AS, (mem_b, mem_b)); "
    "resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_b, fsize_b)); "
    "resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc)); "
    "sys.path.append(root); "
    "tests_dir = os.path.join(root, 'tests'); "
    "suite = unittest.defaultTestLoader.discover(start_dir=tests_dir, top_level_dir=tests_dir); "
    "res = unittest.TextTestRunner(verbosity=2).run(suite); "
    "sys.exit(0 if res.wasSuccessful() else 1)"
)


@dataclass(frozen=True)
class ProofReceipt:
    schema_version: str
    task_id: str
    passed: bool
    exit_code: int
    duration_ms: float
    test_suite_sha256: str
    patch_sha256: str
    tampering_detected: bool
    utc_timestamp: str
    receipt_sha256: str
    stdout_tail: str
    verdict: str = "FAIL"
    verification_mode: str = "in_process"
    sandbox_backend: str = "none"

    def to_dict(self) -> dict:
        return asdict(self)


def _canonical_receipt_payload(receipt: Mapping[str, object]) -> dict[str, object]:
    return {
        "schema_version": receipt["schema_version"],
        "task_id": receipt["task_id"],
        "verdict": receipt.get("verdict", "PASS" if receipt.get("passed") else "FAIL"),
        "passed": receipt["passed"],
        "exit_code": receipt["exit_code"],
        "duration_ms": receipt["duration_ms"],
        "test_suite_sha256": receipt["test_suite_sha256"],
        "patch_sha256": receipt["patch_sha256"],
        "tampering_detected": receipt["tampering_detected"],
        "utc_timestamp": receipt["utc_timestamp"],
        "stdout_tail": receipt["stdout_tail"],
        "verification_mode": receipt.get("verification_mode", "in_process"),
        "sandbox_backend": receipt.get("sandbox_backend", "none"),
    }


def verify_receipt_integrity(receipt: Mapping[str, object], hmac_key: str | None = None) -> bool:
    """Verify receipt_sha256 (or HMAC-SHA256 when hmac_key is provided) over all receipt fields."""
    expected = receipt.get("receipt_sha256")
    if not isinstance(expected, str) or not expected:
        return False
    blob = json.dumps(_canonical_receipt_payload(receipt), sort_keys=True).encode("utf-8")
    if hmac_key:
        actual = hmac.new(hmac_key.encode("utf-8"), blob, hashlib.sha256).hexdigest()
    else:
        actual = hashlib.sha256(blob).hexdigest()
    return hmac.compare_digest(actual, expected)


def _is_safe_rel_path(root: Path, rel: str) -> Path | None:
    """Return resolved destination inside root, or None if rel is absolute or escapes root."""
    if not rel or "\x00" in rel:
        return None
    p = Path(rel)
    if p.is_absolute() or p.anchor:
        return None
    # Reject Windows drive prefixes even when parsed on POSIX
    if len(rel) >= 2 and rel[1] == ":" and rel[0].isalpha():
        return None
    root_resolved = root.resolve()
    dest = (root_resolved / p).resolve()
    try:
        dest.relative_to(root_resolved)
    except ValueError:
        return None
    if dest == root_resolved:
        return None
    return dest


def _collect_test_paths(root: Path, explicit_paths: list[str]) -> list[str]:
    """Union of explicitly protected test paths and all discovered tests/**/*.py or test_*.py files."""
    found = {p.replace("\\", "/") for p in explicit_paths}
    root_resolved = root.resolve()
    for p in root_resolved.rglob("*.py"):
        if not p.is_file():
            continue
        rel = str(p.relative_to(root_resolved)).replace("\\", "/")
        parts = rel.split("/")
        if parts[0] == "tests" or p.name.startswith("test_"):
            found.add(rel)
    return sorted(found)


def _hash_files(root: Path, rel_paths: list[str]) -> str:
    h = hashlib.sha256()
    root_resolved = root.resolve()
    for rel in sorted(rel_paths):
        dest = _is_safe_rel_path(root_resolved, rel)
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        if dest is not None and dest.exists():
            h.update(dest.read_bytes())
        else:
            h.update(b"<MISSING>")
        h.update(b"\0")
    return h.hexdigest()


def _minimal_subprocess_env() -> dict[str, str]:
    """Construct a minimal env so parent secrets/tokens cannot leak into verified test processes."""
    keep_keys = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
    env: dict[str, str] = {k: os.environ[k] for k in keep_keys if k in os.environ}
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env["TMPDIR"] = "/work/.tmp"
    env["TMP"] = "/work/.tmp"
    env["TEMP"] = "/work/.tmp"
    env["HOME"] = "/work/.home"
    return env


class LiveProofVerifier:
    """Materializes repo in an OS sandbox, enforces path/test integrity & rlimits, and verifies patches."""

    def __init__(
        self,
        timeout_s: float = 30.0,
        *,
        sandbox: SandboxConfig | None = None,
        verification_mode: str = "in_process",
        hmac_key: str | None = None,
    ) -> None:
        self.timeout_s = timeout_s
        self.sandbox = sandbox or SandboxConfig()
        self.verification_mode = verification_mode
        self.hmac_key = hmac_key

    def verify(
        self,
        task_id: str,
        base_files: Mapping[str, str],
        patch_files: Mapping[str, str],
        protected_test_paths: list[str],
        *,
        verification_mode: str | None = None,
    ) -> ProofReceipt:
        mode = verification_mode or self.verification_mode
        t0 = datetime.now(timezone.utc)
        start_ns = time.perf_counter_ns()
        patch_blob = json.dumps(dict(sorted(patch_files.items())), sort_keys=True).encode("utf-8")
        patch_sha256 = hashlib.sha256(patch_blob).hexdigest()

        with tempfile.TemporaryDirectory(prefix=f"liveproof_{task_id}_") as tmp:
            tmp_root = Path(tmp)
            root = tmp_root / "work"
            root.mkdir()
            empty_dir = tmp_root / "empty"
            empty_dir.mkdir()
            newroot_dir = tmp_root / "newroot"
            newroot_dir.mkdir()

            for rel, content in base_files.items():
                dest = _is_safe_rel_path(root, rel)
                if dest is None:
                    duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                    return self._sign(
                        task_id=task_id,
                        verdict="FAIL",
                        passed=False,
                        exit_code=98,
                        duration_ms=duration_ms,
                        test_suite_sha256="0" * 64,
                        patch_sha256=patch_sha256,
                        tampering_detected=True,
                        utc_timestamp=t0.isoformat(),
                        stdout_tail=f"REJECTED: base file path escapes sandbox root: {rel}",
                        verification_mode=mode,
                        sandbox_backend="none",
                    )
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8", newline="\n")

            baseline_test_paths = _collect_test_paths(root, protected_test_paths)
            baseline_test_hash = _hash_files(root, baseline_test_paths)

            # Validate ALL candidate patch paths statically before writing any file
            for rel in patch_files:
                if _is_safe_rel_path(root, rel) is None:
                    duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                    return self._sign(
                        task_id=task_id,
                        verdict="FAIL",
                        passed=False,
                        exit_code=98,
                        duration_ms=duration_ms,
                        test_suite_sha256=baseline_test_hash,
                        patch_sha256=patch_sha256,
                        tampering_detected=True,
                        utc_timestamp=t0.isoformat(),
                        stdout_tail=f"REJECTED: candidate patch path escapes sandbox root: {rel}",
                        verification_mode=mode,
                        sandbox_backend="none",
                    )

            # Apply candidate patch inside temporary staging dir
            for rel, content in patch_files.items():
                dest = _is_safe_rel_path(root, rel)
                assert dest is not None
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8", newline="\n")

            post_patch_test_paths = _collect_test_paths(root, protected_test_paths)
            post_patch_test_hash = _hash_files(root, post_patch_test_paths)
            tampering_detected = (
                post_patch_test_paths != baseline_test_paths
                or post_patch_test_hash != baseline_test_hash
            )

            if tampering_detected:
                duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return self._sign(
                    task_id=task_id,
                    verdict="FAIL",
                    passed=False,
                    exit_code=99,
                    duration_ms=duration_ms,
                    test_suite_sha256=baseline_test_hash,
                    patch_sha256=patch_sha256,
                    tampering_detected=True,
                    utc_timestamp=t0.isoformat(),
                    stdout_tail="REJECTED: protected or discovered test suite modified/extended by candidate patch.",
                    verification_mode=mode,
                    sandbox_backend="none",
                )

            # Fail closed: NEVER execute untrusted code without an active OS sandbox
            sandbox_backend = detect_sandbox_backend(self.sandbox.backend)
            if sandbox_backend is None:
                duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return self._sign(
                    task_id=task_id,
                    verdict="UNVERIFIED",
                    passed=False,
                    exit_code=97,
                    duration_ms=duration_ms,
                    test_suite_sha256=baseline_test_hash,
                    patch_sha256=patch_sha256,
                    tampering_detected=False,
                    utc_timestamp=t0.isoformat(),
                    stdout_tail="UNVERIFIED: no OS sandbox backend available; untrusted code was not executed.",
                    verification_mode=mode,
                    sandbox_backend="none",
                )

            # Prepare sandbox-internal tmp/home dirs inside /work
            (root / ".tmp").mkdir(exist_ok=True)
            (root / ".home").mkdir(exist_ok=True)
            drop_kw = _sandbox_drop_privs_kwargs(tmp_root, root, empty_dir, newroot_dir)

            inner_cmd = [
                sys.executable,
                "-I",
                "-c",
                _ISOLATED_RUNNER_CODE,
                "/work",
                str(self.sandbox.cpu_limit_s),
                str(self.sandbox.memory_limit_mb * 1024 * 1024),
                str(self.sandbox.max_procs),
                str(self.sandbox.max_fsize_mb * 1024 * 1024),
            ]
            if sandbox_backend == "bwrap":
                cmd = _build_bwrap_cmd(root, empty_dir, inner_cmd)
            else:
                cmd = _build_unshare_cmd(newroot_dir, root, inner_cmd)

            try:
                proc = subprocess.run(
                    cmd,
                    cwd=root,
                    env=_minimal_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                    **drop_kw,
                )
            except subprocess.TimeoutExpired:
                duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return self._sign(
                    task_id=task_id,
                    verdict="FAIL",
                    passed=False,
                    exit_code=124,
                    duration_ms=duration_ms,
                    test_suite_sha256=baseline_test_hash,
                    patch_sha256=patch_sha256,
                    tampering_detected=False,
                    utc_timestamp=t0.isoformat(),
                    stdout_tail=f"TIMEOUT: verification exceeded {self.timeout_s:.2f}s.",
                    verification_mode=mode,
                    sandbox_backend=sandbox_backend,
                )

            duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            combined = (proc.stdout + "\n" + proc.stderr).strip()
            tail = "\n".join(combined.splitlines()[-8:])
            ok = proc.returncode == 0
            return self._sign(
                task_id=task_id,
                verdict="PASS" if ok else "FAIL",
                passed=ok,
                exit_code=proc.returncode,
                duration_ms=duration_ms,
                test_suite_sha256=baseline_test_hash,
                patch_sha256=patch_sha256,
                tampering_detected=False,
                utc_timestamp=t0.isoformat(),
                stdout_tail=tail,
                verification_mode=mode,
                sandbox_backend=sandbox_backend,
            )

    def _sign(
        self,
        *,
        task_id: str,
        verdict: str,
        passed: bool,
        exit_code: int,
        duration_ms: float,
        test_suite_sha256: str,
        patch_sha256: str,
        tampering_detected: bool,
        utc_timestamp: str,
        stdout_tail: str,
        verification_mode: str,
        sandbox_backend: str,
    ) -> ProofReceipt:
        rounded_ms = round(duration_ms, 2)
        payload = {
            "schema_version": "drift_receipt.v1",
            "task_id": task_id,
            "verdict": verdict,
            "passed": passed,
            "exit_code": exit_code,
            "duration_ms": rounded_ms,
            "test_suite_sha256": test_suite_sha256,
            "patch_sha256": patch_sha256,
            "tampering_detected": tampering_detected,
            "utc_timestamp": utc_timestamp,
            "stdout_tail": stdout_tail,
            "verification_mode": verification_mode,
            "sandbox_backend": sandbox_backend,
        }
        blob = json.dumps(payload, sort_keys=True).encode("utf-8")
        hmac_key = self.hmac_key if self.hmac_key is not None else os.environ.get("WAVEPROOF_RECEIPT_HMAC_KEY")
        if hmac_key:
            receipt_sha256 = hmac.new(hmac_key.encode("utf-8"), blob, hashlib.sha256).hexdigest()
        else:
            receipt_sha256 = hashlib.sha256(blob).hexdigest()
        return ProofReceipt(
            schema_version="drift_receipt.v1",
            task_id=task_id,
            passed=passed,
            exit_code=exit_code,
            duration_ms=rounded_ms,
            test_suite_sha256=test_suite_sha256,
            patch_sha256=patch_sha256,
            tampering_detected=tampering_detected,
            utc_timestamp=utc_timestamp,
            receipt_sha256=receipt_sha256,
            stdout_tail=stdout_tail,
            verdict=verdict,
            verification_mode=verification_mode,
            sandbox_backend=sandbox_backend,
        )
