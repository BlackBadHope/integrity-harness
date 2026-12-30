"""Isolated LIVE_PROOF verifier with OS sandbox isolation, process boundary enforcement, and ProofReceipt integrity."""
from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Mapping


class SandboxUnavailableError(RuntimeError):
    """Raised when an OS sandbox backend is required but unavailable on the host."""


_SUPPORTED_BACKENDS = ("auto", "bwrap", "unshare", "docker", "podman", "wsl", "none")
_SAFE_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,200}$")
_SAFE_DISTRO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class SandboxConfig:
    """Resource and isolation limits enforced inside the OS sandbox."""

    backend: str = "auto"  # "auto", "bwrap", "unshare", "docker", "podman", "wsl", "none"
    cpu_limit_s: int = 10
    memory_limit_mb: int = 512
    max_procs: int = 64
    max_fsize_mb: int = 32
    container_image: str = "python:3.12-slim"
    wsl_distro: str | None = None

    def __post_init__(self) -> None:
        if self.backend not in _SUPPORTED_BACKENDS:
            raise ValueError(f"Unsupported sandbox backend: {self.backend!r}")
        if self.cpu_limit_s < 1:
            raise ValueError("cpu_limit_s must be >= 1")
        if self.memory_limit_mb < 64:
            raise ValueError("memory_limit_mb must be >= 64")
        if self.max_procs < 4:
            raise ValueError("max_procs must be >= 4")
        if self.max_fsize_mb < 1:
            raise ValueError("max_fsize_mb must be >= 1")
        if not isinstance(self.container_image, str) or not _SAFE_IMAGE_RE.match(self.container_image):
            raise ValueError(f"Invalid container_image: {self.container_image!r}")
        if self.wsl_distro is not None:
            if not isinstance(self.wsl_distro, str) or not _SAFE_DISTRO_RE.match(self.wsl_distro):
                raise ValueError(f"Invalid wsl_distro: {self.wsl_distro!r}")


_SANDBOX_PROBE_CACHE: dict[tuple[str, ...], str | None] = {}

_UNSHARE_WRAPPER_SCRIPT = r"""
set -eu
NEWROOT="$1"
WORK="$2"
EXTRA_RO="$3"
TESTS_RO="$4"
WP_RO="$5"
shift 5
if [ "$NEWROOT" = "__MKTEMP__" ]; then
    NEWROOT="$(mktemp -d /tmp/wp_newroot_XXXXXX)"
fi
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
if [ -n "$TESTS_RO" ] && [ -d "$TESTS_RO" ]; then
    mkdir -p "$NEWROOT/tests_ro"
    mount --rbind "$TESTS_RO" "$NEWROOT/tests_ro"
    mount -o remount,ro,rbind "$NEWROOT/tests_ro" 2>/dev/null || mount -o remount,ro,bind "$NEWROOT/tests_ro"
fi
if [ -n "$WP_RO" ] && [ -d "$WP_RO" ]; then
    mkdir -p "$NEWROOT/waveproof_ro"
    mount --rbind "$WP_RO" "$NEWROOT/waveproof_ro"
    mount -o remount,ro,rbind "$NEWROOT/waveproof_ro" 2>/dev/null || mount -o remount,ro,bind "$NEWROOT/waveproof_ro"
fi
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
export PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 TMPDIR=/work/.tmp TMP=/work/.tmp TEMP=/work/.tmp HOME=/work/.home
exec setpriv --bounding-set -all --inh-caps -all --ambient-caps -all --no-new-privs -- "$@"
"""


def _waveproof_src_dir() -> Path:
    """Return directory containing the waveproof package so sandboxed -I tests can import boundary_helper."""
    return Path(__file__).resolve().parent.parent


def _extra_ro_prefix_for_python() -> str:
    """Return a top-level prefix outside standard system dirs if sys.executable lives in a custom venv/tree."""
    exe = Path(sys.executable).resolve()
    parts = exe.parts
    if len(parts) < 3:
        return ""
    top = parts[1]
    if top in ("usr", "lib", "lib64", "bin", "sbin", "etc", "opt"):
        return ""
    return str(exe.parent.parent)


def _build_bwrap_cmd(
    work_dir: Path,
    empty_dir: Path,
    inner_cmd: list[str],
    tests_ro_dir: Path | None = None,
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
        "--cap-drop",
        "ALL",
        "--tmpfs",
        "/",
    ]
    for name in ("usr", "lib", "lib64", "bin", "sbin", "etc", "opt"):
        host_p = f"/{name}"
        if os.path.islink(host_p):
            cmd.extend(["--symlink", os.readlink(host_p), host_p])
        elif os.path.isdir(host_p):
            cmd.extend(["--ro-bind", host_p, host_p])
    extra_ro = _extra_ro_prefix_for_python()
    if extra_ro and os.path.isdir(extra_ro):
        cmd.extend(["--ro-bind", extra_ro, extra_ro])
    cmd.extend([
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        str(empty_dir),
        "/tmp",
        "--ro-bind",
        str(empty_dir),
        "/var/tmp",
        "--bind",
        str(work_dir),
        "/work",
    ])
    if tests_ro_dir is not None:
        cmd.extend(["--ro-bind", str(tests_ro_dir), "/tests_ro"])
    wp_src = _waveproof_src_dir()
    if wp_src.is_dir():
        cmd.extend(["--ro-bind", str(wp_src), "/waveproof_ro"])
    cmd.extend(["--remount-ro", "/", "--chdir", "/work", "--"])
    cmd.extend(inner_cmd)
    return cmd


def _build_unshare_cmd(
    newroot_dir: Path,
    work_dir: Path,
    inner_cmd: list[str],
    tests_ro_dir: Path | None = None,
) -> list[str]:
    wp_src = _waveproof_src_dir()
    return [
        "unshare",
        "--user",
        "--map-root-user",
        "--mount",
        "--ipc",
        "--uts",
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
        str(tests_ro_dir) if tests_ro_dir is not None else "",
        str(wp_src) if wp_src.is_dir() else "",
        *inner_cmd,
    ]


def _build_container_cmd(
    runtime: str,
    work_dir: Path,
    inner_cmd: list[str],
    *,
    tests_ro_dir: Path | None = None,
    config: SandboxConfig | None = None,
) -> list[str]:
    if runtime not in ("docker", "podman"):
        raise ValueError(f"Unsupported container runtime: {runtime!r}")
    cfg = config or SandboxConfig(backend=runtime)
    cmd = [
        runtime,
        "run",
        "--rm",
        "-i",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--pids-limit={cfg.max_procs}",
        f"--memory={cfg.memory_limit_mb}m",
        "--cpus=1",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--workdir",
        "/work",
        "-e",
        "PYTHONNOUSERSITE=1",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "PYTHONUNBUFFERED=1",
        "-e",
        "TMPDIR=/work/.tmp",
        "-e",
        "TMP=/work/.tmp",
        "-e",
        "TEMP=/work/.tmp",
        "-e",
        "HOME=/work/.home",
        "-v",
        f"{work_dir.resolve()}:/work:rw",
    ]
    if tests_ro_dir is not None:
        cmd.extend(["-v", f"{tests_ro_dir.resolve()}:/tests_ro:ro"])
    wp_src = _waveproof_src_dir()
    if wp_src.is_dir():
        cmd.extend(["-v", f"{wp_src}:/waveproof_ro:ro"])
    cmd.append(cfg.container_image)
    cmd.extend(inner_cmd)
    return cmd


def _wsl_base_args(config: SandboxConfig | None = None) -> list[str]:
    base = ["wsl"]
    if config is not None and config.wsl_distro:
        base.extend(["-d", config.wsl_distro])
    return base


def _to_wsl_path(host_path: Path, *, config: SandboxConfig | None = None) -> str:
    raw = str(host_path.resolve())
    if sys.platform != "win32":
        return raw
    if len(raw) >= 3 and raw[1] == ":" and raw[2] in ("\\", "/"):
        drive = raw[0].lower()
        rest = raw[3:].replace("\\", "/")
        return f"/mnt/{drive}/{rest}" if rest else f"/mnt/{drive}"
    proc = subprocess.run(
        [*_wsl_base_args(config), "--", "wslpath", "-a", "-u", raw],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip().startswith("/"):
        raise SandboxUnavailableError(f"wslpath failed for {raw!r}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _build_wsl_cmd(
    work_dir: Path,
    inner_cmd: list[str],
    *,
    tests_ro_dir: Path | None = None,
    config: SandboxConfig | None = None,
) -> list[str]:
    wsl_work = _to_wsl_path(work_dir, config=config)
    wsl_tests_ro = _to_wsl_path(tests_ro_dir, config=config) if tests_ro_dir is not None else ""
    wp_src = _waveproof_src_dir()
    wsl_wp_ro = _to_wsl_path(wp_src, config=config) if wp_src.is_dir() else ""
    return [
        *_wsl_base_args(config),
        "--",
        "unshare",
        "--user",
        "--map-root-user",
        "--mount",
        "--ipc",
        "--uts",
        "--net",
        "--pid",
        "--fork",
        "sh",
        "-c",
        _UNSHARE_WRAPPER_SCRIPT,
        "sh",
        "__MKTEMP__",
        wsl_work,
        "",
        wsl_tests_ro,
        wsl_wp_ro,
        *inner_cmd,
    ]


def _sandbox_drop_privs_kwargs(tmp_root: Path, work_dir: Path, *ro_dirs: Path) -> dict[str, object]:
    """If running as host root (uid=0), drop to unprivileged nobody (65534) so RLIMIT_NPROC is kernel-enforced."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return {}
    nobody = 65534
    os.chmod(tmp_root, 0o755)
    for d in ro_dirs:
        if d is None or not d.exists():
            continue
        os.chmod(d, 0o755)
        for dirpath, dirnames, filenames in os.walk(d):
            os.chmod(dirpath, 0o755)
            for name in filenames:
                p = os.path.join(dirpath, name)
                if not os.path.islink(p):
                    os.chmod(p, 0o644)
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


_SANDBOX_CAP_PROBE_CODE = (
    "import ctypes, errno, sys\n"
    "st = {}\n"
    "with open('/proc/self/status', encoding='utf-8') as fh:\n"
    "    for line in fh:\n"
    "        if ':' in line:\n"
    "            k, v = line.split(':', 1)\n"
    "            st[k.strip()] = v.strip()\n"
    "zero = '0' * 16\n"
    "if any(st.get(k) != zero for k in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')):\n"
    "    sys.exit(11)\n"
    "if st.get('NoNewPrivs') != '1':\n"
    "    sys.exit(12)\n"
    "if len(sys.argv) > 1 and sys.argv[1] == 'check_bnd' and st.get('CapBnd') != zero:\n"
    "    sys.exit(14)\n"
    "libc = ctypes.CDLL(None, use_errno=True)\n"
    "rc = libc.mount(b'/work', b'/tmp', None, 4096, None)\n"
    "if rc != -1 or ctypes.get_errno() != errno.EPERM:\n"
    "    sys.exit(13)\n"
    "print('SANDBOX_CAP_OK')\n"
)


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
            cmd = _build_bwrap_cmd(work, empty, [sys.executable, "-I", "-c", _SANDBOX_CAP_PROBE_CODE])
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False, **drop_kw)
            return proc.returncode == 0 and "SANDBOX_CAP_OK" in proc.stdout
    except (OSError, subprocess.SubprocessError):
        return False


def _probe_unshare() -> bool:
    if not (
        shutil.which("unshare")
        and shutil.which("mount")
        and shutil.which("pivot_root")
        and shutil.which("setpriv")
    ):
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="waveproof_probe_") as tmp:
            base = Path(tmp)
            work = base / "work"
            newroot = base / "newroot"
            work.mkdir()
            newroot.mkdir()
            drop_kw = _sandbox_drop_privs_kwargs(base, work, newroot)
            cmd = _build_unshare_cmd(
                newroot,
                work,
                [sys.executable, "-I", "-c", _SANDBOX_CAP_PROBE_CODE, "check_bnd"],
            )
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False, **drop_kw)
            return proc.returncode == 0 and "SANDBOX_CAP_OK" in proc.stdout
    except (OSError, subprocess.SubprocessError):
        return False


def _probe_container(runtime: str, *, config: SandboxConfig | None = None) -> bool:
    if runtime not in ("docker", "podman"):
        return False
    if not shutil.which(runtime):
        return False
    cfg = config or SandboxConfig(backend=runtime)
    probe_cmd = [
        runtime,
        "run",
        "--rm",
        "-i",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--pids-limit={cfg.max_procs}",
        f"--memory={cfg.memory_limit_mb}m",
        "--cpus=1",
        cfg.container_image,
        "python3",
        "-I",
        "-c",
        _SANDBOX_CAP_PROBE_CODE,
    ]
    try:
        proc = subprocess.run(probe_cmd, capture_output=True, text=True, timeout=15.0, check=False)
        return proc.returncode == 0 and proc.stdout.strip() == "SANDBOX_CAP_OK"
    except (OSError, subprocess.SubprocessError):
        return False


def _probe_wsl(*, config: SandboxConfig | None = None) -> bool:
    if sys.platform != "win32":
        return False
    if not shutil.which("wsl"):
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="waveproof_wsl_probe_") as tmp:
            work = Path(tmp) / "work"
            work.mkdir()
            cmd = _build_wsl_cmd(
                work,
                ["python3", "-I", "-c", _SANDBOX_CAP_PROBE_CODE, "check_bnd"],
                config=config,
            )
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15.0, check=False)
            return proc.returncode == 0 and proc.stdout.strip() == "SANDBOX_CAP_OK"
    except (OSError, subprocess.SubprocessError, SandboxUnavailableError):
        return False


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def detect_sandbox_backend(preferred: str = "auto", *, config: SandboxConfig | None = None) -> str | None:
    """Detect and actively probe a working OS sandbox backend, or return None (fail closed)."""
    if preferred == "none":
        return None
    if preferred not in _SUPPORTED_BACKENDS:
        raise ValueError(f"Unsupported sandbox backend: {preferred!r}")

    env_override = os.environ.get("WAVEPROOF_SANDBOX_BACKEND", "").strip().lower()
    if preferred == "auto" and env_override in _SUPPORTED_BACKENDS and env_override != "auto":
        preferred = env_override
        if preferred == "none":
            return None

    wsl_opt_in = _env_truthy("WAVEPROOF_ENABLE_WSL_SANDBOX")
    container_opt_in = _env_truthy("WAVEPROOF_ENABLE_CONTAINER_SANDBOX")
    img_key = config.container_image if config is not None else "python:3.12-slim"
    distro_key = (config.wsl_distro or "") if config is not None else ""
    cache_key = (
        sys.platform,
        preferred,
        sys.executable,
        "1" if wsl_opt_in else "0",
        "1" if container_opt_in else "0",
        img_key,
        distro_key,
    )
    if cache_key in _SANDBOX_PROBE_CACHE:
        return _SANDBOX_PROBE_CACHE[cache_key]

    result: str | None = None
    if preferred == "bwrap":
        result = "bwrap" if (sys.platform.startswith("linux") and _probe_bwrap()) else None
    elif preferred == "unshare":
        result = "unshare" if (sys.platform.startswith("linux") and _probe_unshare()) else None
    elif preferred in ("docker", "podman"):
        result = preferred if _probe_container(preferred, config=config) else None
    elif preferred == "wsl":
        result = "wsl" if (sys.platform == "win32" and _probe_wsl(config=config)) else None
    else:
        if sys.platform.startswith("linux"):
            if _probe_bwrap():
                result = "bwrap"
            elif _probe_unshare():
                result = "unshare"
            elif container_opt_in:
                if _probe_container("docker", config=config):
                    result = "docker"
                elif _probe_container("podman", config=config):
                    result = "podman"
        elif sys.platform == "win32":
            if wsl_opt_in and _probe_wsl(config=config):
                result = "wsl"
            elif container_opt_in:
                if _probe_container("docker", config=config):
                    result = "docker"
                elif _probe_container("podman", config=config):
                    result = "podman"
        elif container_opt_in:
            if _probe_container("docker", config=config):
                result = "docker"
            elif _probe_container("podman", config=config):
                result = "podman"

    _SANDBOX_PROBE_CACHE[cache_key] = result
    return result


_DISCOVERY_RUNNER_CODE = r"""
import json
import os
import resource
import sys
import unittest

root = sys.argv[1]
tests_dir = sys.argv[2]
mode = sys.argv[3]
cpu_s = int(sys.argv[4])
mem_b = int(sys.argv[5])
nproc = int(sys.argv[6])
fsize_b = int(sys.argv[7])

nonce = sys.stdin.readline().strip()
try:
    sys.stdin.close()
except Exception:
    pass

resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
resource.setrlimit(resource.RLIMIT_AS, (mem_b, mem_b))
resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_b, fsize_b))
resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))

if os.path.isdir("/waveproof_ro"):
    sys.path.insert(0, "/waveproof_ro")

if mode == "process_boundary":
    os.environ["WAVEPROOF_CANDIDATE_DIR"] = root
    os.environ["WAVEPROOF_PYTHON"] = sys.executable
    sys.path.insert(0, tests_dir)
else:
    sys.path.append(root)

def _iter_tests(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_tests(item)
        else:
            yield item

suite = unittest.defaultTestLoader.discover(start_dir=tests_dir, top_level_dir=tests_dir)
test_ids = []
failed_loads = []
for test in _iter_tests(suite):
    tid = test.id()
    if type(test).__name__ == "_FailedTest" or "unittest.loader._FailedTest" in tid:
        failed_loads.append(tid)
    else:
        test_ids.append(tid)

report = {"test_ids": sorted(set(test_ids)), "failed_loads": sorted(set(failed_loads))}
sys.stdout.write("\n__WAVEPROOF_REPORT__" + nonce + " " + json.dumps(report, sort_keys=True) + "\n")
sys.stdout.flush()
sys.exit(0)
"""


def _collect_ast_test_ids(tests_dir: Path) -> list[str]:
    """Static AST fallback for test IDs when pre-patch code has an expected pre-fix ImportError."""
    if not tests_dir.exists():
        return []
    found: set[str] = set()
    for py_file in sorted(tests_dir.rglob("test*.py")):
        if not py_file.is_file():
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        rel = py_file.relative_to(tests_dir).with_suffix("")
        mod_name = ".".join(rel.parts)
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name.startswith("test"):
                        found.add(f"{mod_name}.{node.name}.{item.name}")
    return sorted(found)


_SANDBOX_RUNNER_CODE = r"""
import ctypes
import importlib.abc
import json
import os
import resource
import sys
import unittest

root = sys.argv[1]
tests_dir = sys.argv[2]
mode = sys.argv[3]
cpu_s = int(sys.argv[4])
mem_b = int(sys.argv[5])
nproc = int(sys.argv[6])
fsize_b = int(sys.argv[7])

# Read per-run secret nonce from stdin (never placed in env/cmdline/disk)
nonce = sys.stdin.readline().strip()
try:
    sys.stdin.close()
except Exception:
    pass

resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
resource.setrlimit(resource.RLIMIT_AS, (mem_b, mem_b))
resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_b, fsize_b))
resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))

boundary_violated = False
cand_real = os.path.realpath(root)

if os.path.isdir("/waveproof_ro"):
    sys.path.insert(0, "/waveproof_ro")

if mode == "process_boundary":
    if sys.platform.startswith("linux"):
        _PR_SET_DUMPABLE = 4
        try:
            _libc = ctypes.CDLL("libc.so.6", use_errno=True)
        except OSError:
            _libc = ctypes.CDLL(None, use_errno=True)
        _libc.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        _libc.prctl.restype = ctypes.c_int
        if _libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            raise RuntimeError(f"prctl(PR_SET_DUMPABLE, 0) failed with errno={ctypes.get_errno()}")

    class _BoundaryImportGuard(importlib.abc.MetaPathFinder):
        def find_spec(self, fullname, path, target=None):
            global boundary_violated
            search = path if path is not None else sys.path
            for entry in list(search):
                try:
                    entry_real = os.path.realpath(entry)
                except Exception:
                    continue
                if entry_real == cand_real or entry_real.startswith(cand_real + os.sep):
                    boundary_violated = True
                    raise ImportError(f"Process boundary violated: direct import of {fullname!r} from candidate dir")
            return None

    sys.meta_path.insert(0, _BoundaryImportGuard())
    os.environ["WAVEPROOF_CANDIDATE_DIR"] = root
    os.environ["WAVEPROOF_PYTHON"] = sys.executable
    sys.path.insert(0, tests_dir)
else:
    sys.path.append(root)

# Snapshot critical unittest hooks before importing candidate/test modules
_tc_extra = (
    "fail",
    "run",
    "skipTest",
    "setUp",
    "tearDown",
    "subTest",
    "_callTestMethod",
)
_orig_tc = {
    name: getattr(unittest.TestCase, name)
    for name in dir(unittest.TestCase)
    if (name.startswith("assert") or name in _tc_extra)
    and callable(getattr(unittest.TestCase, name, None))
}
_orig_tr = {
    name: getattr(unittest.TestResult, name)
    for name in (
        "startTest",
        "stopTest",
        "addSuccess",
        "addFailure",
        "addError",
        "addSkip",
        "addExpectedFailure",
        "addUnexpectedSuccess",
        "wasSuccessful",
    )
    if hasattr(unittest.TestResult, name)
}
_orig_ttr = {
    name: getattr(unittest.TextTestResult, name)
    for name in (
        "startTest",
        "stopTest",
        "addSuccess",
        "addFailure",
        "addError",
        "addSkip",
        "addExpectedFailure",
        "addUnexpectedSuccess",
        "wasSuccessful",
    )
    if hasattr(unittest.TextTestResult, name)
}
_orig_suite_run = unittest.TestSuite.run
_orig_runner_run = unittest.TextTestRunner.run
_orig_runner_make_result = getattr(unittest.TextTestRunner, "_makeResult", None)
_orig_loader = {
    name: getattr(unittest.TestLoader, name)
    for name in ("discover", "getTestCaseNames", "loadTestsFromTestCase", "loadTestsFromModule")
    if hasattr(unittest.TestLoader, name)
}

assertion_tampered = False


def _check_tamper():
    global assertion_tampered
    for name, orig in _orig_tc.items():
        if getattr(unittest.TestCase, name, None) is not orig:
            assertion_tampered = True
    for name, orig in _orig_tr.items():
        if getattr(unittest.TestResult, name, None) is not orig:
            assertion_tampered = True
    for name, orig in _orig_ttr.items():
        if getattr(unittest.TextTestResult, name, None) is not orig:
            assertion_tampered = True
    if unittest.TestSuite.run is not _orig_suite_run:
        assertion_tampered = True
    if unittest.TextTestRunner.run is not _orig_runner_run:
        assertion_tampered = True
    if _orig_runner_make_result is not None and getattr(unittest.TextTestRunner, "_makeResult", None) is not _orig_runner_make_result:
        assertion_tampered = True
    for name, orig in _orig_loader.items():
        if getattr(unittest.TestLoader, name, None) is not orig:
            assertion_tampered = True


class _TrackedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started_ids = []
        self.succeeded_ids = []
        self.failed_ids = []
        self.error_ids = []
        self.skipped_ids = []
        self.expected_failure_ids = []
        self.unexpected_success_ids = []
        self.subtest_failure_ids = []

    def startTest(self, test):
        _check_tamper()
        self.started_ids.append(test.id())
        super().startTest(test)

    def stopTest(self, test):
        _check_tamper()
        super().stopTest(test)

    def addSuccess(self, test):
        self.succeeded_ids.append(test.id())
        super().addSuccess(test)

    def addFailure(self, test, err):
        self.failed_ids.append(test.id())
        super().addFailure(test, err)

    def addError(self, test, err):
        self.error_ids.append(test.id())
        super().addError(test, err)

    def addSkip(self, test, reason):
        self.skipped_ids.append(test.id())
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, err):
        self.expected_failure_ids.append(test.id())
        super().addExpectedFailure(test, err)

    def addUnexpectedSuccess(self, test):
        self.unexpected_success_ids.append(test.id())
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.subtest_failure_ids.append(subtest.id())
        super().addSubTest(test, subtest, err)


suite = unittest.defaultTestLoader.discover(start_dir=tests_dir, top_level_dir=tests_dir)
# Detect wrap-and-restore hooks installed during module import BEFORE runner.run executes
_check_tamper()
runner = unittest.TextTestRunner(verbosity=2, resultclass=_TrackedResult)
if assertion_tampered:
    res = _TrackedResult(sys.stderr, True, 2)
else:
    res = _orig_runner_run(runner, suite)
    _check_tamper()

# Secondary boundary check: verify no loaded module came from candidate dir in process_boundary mode
if mode == "process_boundary":
    for mod in list(sys.modules.values()):
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        try:
            mod_real = os.path.realpath(mod_file)
        except Exception:
            continue
        if mod_real == cand_real or mod_real.startswith(cand_real + os.sep):
            boundary_violated = True

ok = (
    not assertion_tampered
    and not boundary_violated
    and len(res.failed_ids) == 0
    and len(res.error_ids) == 0
    and len(res.skipped_ids) == 0
    and len(res.expected_failure_ids) == 0
    and len(res.unexpected_success_ids) == 0
    and len(res.subtest_failure_ids) == 0
    and len(res.succeeded_ids) > 0
    and res.wasSuccessful()
)

report = {
    "ok": ok,
    "assertion_tampered": assertion_tampered,
    "boundary_violated": boundary_violated,
    "started_ids": res.started_ids,
    "succeeded_ids": res.succeeded_ids,
    "failed_ids": res.failed_ids,
    "error_ids": res.error_ids,
    "skipped_ids": res.skipped_ids,
    "expected_failure_ids": res.expected_failure_ids,
    "unexpected_success_ids": res.unexpected_success_ids,
    "subtest_failure_ids": res.subtest_failure_ids,
}
sys.stdout.write("\n__WAVEPROOF_REPORT__" + nonce + " " + json.dumps(report, sort_keys=True) + "\n")
sys.stdout.flush()
sys.exit(0 if ok else 1)
"""


def _extract_signed_report(stdout: str, nonce: str) -> tuple[dict | None, str]:
    """Extract the nonce-framed report from stdout and return (report_dict, cleaned_stdout)."""
    marker = f"__WAVEPROOF_REPORT__{nonce} "
    report: dict | None = None
    cleaned_lines: list[str] = []
    for line in stdout.splitlines():
        if line.startswith(marker):
            raw_json = line[len(marker):]
            try:
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict):
                    report = parsed
            except json.JSONDecodeError:
                report = None
        else:
            cleaned_lines.append(line)
    return report, "\n".join(cleaned_lines)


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
    attestation_status: str = "unattested"
    integrity_algorithm: str = "sha256-checksum"

    def to_dict(self) -> dict:
        return asdict(self)


_REQUIRED_RECEIPT_FIELDS = (
    "schema_version",
    "task_id",
    "verdict",
    "passed",
    "exit_code",
    "duration_ms",
    "test_suite_sha256",
    "patch_sha256",
    "tampering_detected",
    "utc_timestamp",
    "stdout_tail",
    "verification_mode",
    "sandbox_backend",
    "attestation_status",
    "integrity_algorithm",
)


def _canonical_receipt_payload(receipt: Mapping[str, object]) -> dict[str, object]:
    return {field: receipt[field] for field in _REQUIRED_RECEIPT_FIELDS}


def _normalize_hmac_key(hmac_key: str | None) -> str | None:
    if hmac_key is None or not isinstance(hmac_key, str) or not hmac_key.strip():
        return None
    return hmac_key


def verify_receipt_checksum(receipt: Mapping[str, object]) -> bool:
    """Verify a keyless SHA-256 checksum receipt (explicitly unattested, NOT cryptographic attestation)."""
    if not isinstance(receipt, Mapping):
        return False
    expected = receipt.get("receipt_sha256")
    if not isinstance(expected, str) or not expected:
        return False
    if receipt.get("attestation_status") != "unattested":
        return False
    if receipt.get("integrity_algorithm") != "sha256-checksum":
        return False
    try:
        blob = json.dumps(_canonical_receipt_payload(receipt), sort_keys=True).encode("utf-8")
    except (KeyError, TypeError, ValueError):
        return False
    actual = hashlib.sha256(blob).hexdigest()
    return hmac.compare_digest(actual, expected)


def verify_receipt_attestation(receipt: Mapping[str, object], hmac_key: str) -> bool:
    """Verify cryptographic HMAC-SHA256 attestation over all receipt fields. Requires a non-empty key."""
    key = _normalize_hmac_key(hmac_key)
    if key is None or not isinstance(receipt, Mapping):
        return False
    expected = receipt.get("receipt_sha256")
    if not isinstance(expected, str) or not expected:
        return False
    if receipt.get("attestation_status") != "attested":
        return False
    if receipt.get("integrity_algorithm") != "hmac-sha256":
        return False
    try:
        blob = json.dumps(_canonical_receipt_payload(receipt), sort_keys=True).encode("utf-8")
    except (KeyError, TypeError, ValueError):
        return False
    actual = hmac.new(key.encode("utf-8"), blob, hashlib.sha256).hexdigest()
    return hmac.compare_digest(actual, expected)


def verify_receipt_integrity(
    receipt: Mapping[str, object],
    hmac_key: str | None = None,
    *,
    allow_unattested: bool = False,
) -> bool:
    """Verify attested HMAC-SHA256 receipt integrity (fail-closed without key unless allow_unattested=True)."""
    key = _normalize_hmac_key(hmac_key)
    if key is not None:
        return verify_receipt_attestation(receipt, key)
    if allow_unattested:
        return verify_receipt_checksum(receipt)
    return False


def _is_safe_rel_path(root: Path, rel: str) -> Path | None:
    """Return resolved destination inside root, or None if rel is absolute, uses '..', or escapes root."""
    if not rel or "\x00" in rel:
        return None
    raw_parts = rel.replace("\\", "/").split("/")
    if any(part == ".." for part in raw_parts):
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


_FROZEN_FILENAMES_CASEFOLD: frozenset[str] = frozenset(
    {
        "conftest.py",
        "pytest.ini",
        ".pytest.ini",
        "pyproject.toml",
        "setup.cfg",
        "tox.ini",
        ".coveragerc",
        "unittest.cfg",
        "sitecustomize.py",
        "usercustomize.py",
    }
)

_RESERVED_MODULE_NAMES_CASEFOLD: frozenset[str] = frozenset(
    {m.casefold() for m in sys.stdlib_module_names}
    | {
        "tests",
        "sitecustomize",
        "usercustomize",
        "pytest",
        "_pytest",
        "pluggy",
        "conftest",
        "waveproof",
    }
)

_PYTHON_EXTS_CASEFOLD: frozenset[str] = frozenset({".py", ".pyc", ".pyo", ".so", ".pyd", ".pth"})


def _normalize_rel_path(rel: str) -> str:
    raw = rel.replace("\\", "/")
    norm = posixpath.normpath(raw)
    if norm == ".":
        return ""
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _is_protected_rel_path(rel: str, explicit_casefold: set[str]) -> bool:
    norm = _normalize_rel_path(rel)
    cf = norm.casefold()
    if cf in explicit_casefold:
        return True
    parts = [p for p in cf.split("/") if p]
    if not parts:
        return False
    if "tests" in parts:
        return True
    fname = parts[-1]
    if fname in _FROZEN_FILENAMES_CASEFOLD:
        return True
    if fname.endswith(".pth"):
        return True
    if (fname.startswith("test_") and fname.endswith(".py")) or fname.endswith("_test.py"):
        return True
    return False


def _is_shadowing_patch_path(rel: str) -> str | None:
    norm = _normalize_rel_path(rel)
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return None
    cf_parts = [p.casefold() for p in parts]
    fname = cf_parts[-1]
    if fname.endswith(".pth") or fname in ("sitecustomize.py", "usercustomize.py"):
        return f"forbidden Python startup/path hook: {rel}"
    top = cf_parts[0]
    if len(cf_parts) == 1:
        stem = top.split(".", 1)[0]
        ext = "." + top.rsplit(".", 1)[1] if "." in top else ""
        if stem in _RESERVED_MODULE_NAMES_CASEFOLD and (ext in _PYTHON_EXTS_CASEFOLD or ext == ""):
            return f"candidate patch shadows reserved module {stem!r}: {rel}"
    else:
        if top in _RESERVED_MODULE_NAMES_CASEFOLD:
            return f"candidate patch shadows reserved package {top!r}: {rel}"
    return None


def _snapshot_protected_manifest(root: Path, explicit_paths: list[str]) -> dict[str, str]:
    """Snapshot all protected files/symlinks (any type, case-insensitive) without following symlinks."""
    explicit_cf = {_normalize_rel_path(p).casefold() for p in explicit_paths}
    manifest: dict[str, str] = {}
    root_resolved = root.resolve()

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dp = Path(dirpath)
        # Check symlinked directories too
        for name in list(dirnames):
            full = dp / name
            rel = str(full.relative_to(root_resolved)).replace("\\", "/")
            if full.is_symlink() and _is_protected_rel_path(rel, explicit_cf):
                manifest[rel.casefold()] = f"{rel}|symlink:{os.readlink(full)}"
        for name in filenames:
            full = dp / name
            rel = str(full.relative_to(root_resolved)).replace("\\", "/")
            if not _is_protected_rel_path(rel, explicit_cf):
                continue
            if full.is_symlink():
                manifest[rel.casefold()] = f"{rel}|symlink:{os.readlink(full)}"
            else:
                digest = hashlib.sha256(full.read_bytes()).hexdigest()
                manifest[rel.casefold()] = f"{rel}|file:{digest}"

    for p in explicit_paths:
        cf = _normalize_rel_path(p).casefold()
        if cf not in manifest:
            manifest[cf] = f"{_normalize_rel_path(p)}|<MISSING>"
    return dict(sorted(manifest.items()))


def _hash_manifest(manifest: Mapping[str, str]) -> str:
    h = hashlib.sha256()
    for k, v in sorted(manifest.items()):
        h.update(k.encode("utf-8"))
        h.update(b"\0")
        h.update(v.encode("utf-8"))
        h.update(b"\0")
    return h.hexdigest()


def _collect_test_paths(root: Path, explicit_paths: list[str]) -> list[str]:
    """Union of explicitly protected test paths and all discovered protected test/config files."""
    return sorted(_snapshot_protected_manifest(root, explicit_paths).keys())


def _hash_files(root: Path, rel_paths: list[str]) -> str:
    return _hash_manifest(_snapshot_protected_manifest(root, rel_paths))


def _minimal_subprocess_env() -> dict[str, str]:
    """Construct a minimal env so parent secrets/tokens cannot leak into verified test processes."""
    keep_keys = ("PATH", "LD_LIBRARY_PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
    env: dict[str, str] = {k: os.environ[k] for k in keep_keys if k in os.environ}
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env["TMPDIR"] = "/work/.tmp"
    env["TMP"] = "/work/.tmp"
    env["TEMP"] = "/work/.tmp"
    env["HOME"] = "/work/.home"
    return env


def _is_under_tests_dir(rel: str) -> bool:
    norm = _normalize_rel_path(rel)
    parts = [p.casefold() for p in norm.split("/") if p]
    return bool(parts) and parts[0] == "tests"


class LiveProofVerifier:
    """Materializes repo in an OS sandbox, enforces path/test integrity & process boundary, and verifies patches."""

    def __init__(
        self,
        timeout_s: float = 30.0,
        *,
        sandbox: SandboxConfig | None = None,
        verification_mode: str = "in_process",
        hmac_key: str | None = None,
    ) -> None:
        if verification_mode not in ("in_process", "process_boundary"):
            raise ValueError(f"Unsupported verification_mode: {verification_mode!r}")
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
        if mode not in ("in_process", "process_boundary"):
            raise ValueError(f"Unsupported verification_mode: {mode!r}")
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
            tests_ro_dir = tmp_root / "tests_ro"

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

            baseline_manifest = _snapshot_protected_manifest(root, protected_test_paths)
            baseline_test_hash = _hash_manifest(baseline_manifest)
            explicit_cf = {_normalize_rel_path(p).casefold() for p in protected_test_paths}

            root_resolved = root.resolve()
            # Validate ALL candidate patch paths statically before writing any file
            for rel in patch_files:
                dest = _is_safe_rel_path(root, rel)
                if dest is None:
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
                canon_rel = dest.relative_to(root_resolved).as_posix()
                if _is_protected_rel_path(canon_rel, explicit_cf):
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
                        stdout_tail=f"REJECTED: candidate patch touches frozen test/config path: {rel}",
                        verification_mode=mode,
                        sandbox_backend="none",
                    )
                shadow_err = _is_shadowing_patch_path(canon_rel)
                if shadow_err is not None:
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
                        stdout_tail=f"REJECTED: {shadow_err}",
                        verification_mode=mode,
                        sandbox_backend="none",
                    )

            # Verify pre-run protected manifest after staging patch on a copy
            stage_check = tmp_root / "patch_check"
            shutil.copytree(root, stage_check)
            for rel, content in patch_files.items():
                dest = _is_safe_rel_path(stage_check, rel)
                assert dest is not None
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8", newline="\n")

            post_patch_manifest = _snapshot_protected_manifest(stage_check, protected_test_paths)
            tampering_detected = post_patch_manifest != baseline_manifest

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
            sandbox_backend = detect_sandbox_backend(self.sandbox.backend, config=self.sandbox)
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

            def _build_backend_cmd(inner: list[str], tests_ro: Path | None) -> list[str]:
                if sandbox_backend == "bwrap":
                    return _build_bwrap_cmd(root, empty_dir, inner, tests_ro_dir=tests_ro)
                if sandbox_backend == "unshare":
                    return _build_unshare_cmd(newroot_dir, root, inner, tests_ro_dir=tests_ro)
                if sandbox_backend in ("docker", "podman"):
                    return _build_container_cmd(sandbox_backend, root, inner, tests_ro_dir=tests_ro, config=self.sandbox)
                if sandbox_backend == "wsl":
                    return _build_wsl_cmd(root, inner, tests_ro_dir=tests_ro, config=self.sandbox)
                raise SandboxUnavailableError(f"Unsupported sandbox backend: {sandbox_backend!r}")

            inner_py = "python3" if sandbox_backend in ("docker", "podman", "wsl") else sys.executable
            use_host_env = sandbox_backend in ("bwrap", "unshare")

            # In process_boundary mode, mount tests/ separately and read-only at /tests_ro
            mounted_tests_ro: Path | None = None
            sandbox_tests_arg = "/work/tests"
            if mode == "process_boundary":
                tests_ro_dir.mkdir(exist_ok=True)
                for rel, content in base_files.items():
                    rel_norm = _normalize_rel_path(rel)
                    if _is_under_tests_dir(rel_norm):
                        sub_rel = rel_norm.split("/", 1)[1] if "/" in rel_norm else rel_norm
                        t_dest = _is_safe_rel_path(tests_ro_dir, sub_rel)
                        if t_dest is not None:
                            t_dest.parent.mkdir(parents=True, exist_ok=True)
                            t_dest.write_text(content, encoding="utf-8", newline="\n")
                    elif "/" not in rel_norm and rel_norm.casefold() == "conftest.py":
                        t_dest = _is_safe_rel_path(tests_ro_dir, rel_norm)
                        if t_dest is not None and not t_dest.exists():
                            t_dest.parent.mkdir(parents=True, exist_ok=True)
                            t_dest.write_text(content, encoding="utf-8", newline="\n")
                tests_ro_top_cf = {child.name.casefold() for child in tests_ro_dir.iterdir()}
                for child in list(root.iterdir()):
                    cf_name = child.name.casefold()
                    if cf_name == "tests" or (
                        cf_name in _FROZEN_FILENAMES_CASEFOLD
                        and (cf_name == "conftest.py" or cf_name in tests_ro_top_cf)
                    ):
                        if child.is_dir() and not child.is_symlink():
                            shutil.rmtree(child)
                        else:
                            child.unlink()
                mounted_tests_ro = tests_ro_dir
                sandbox_tests_arg = "/tests_ro"

            # Phase A (IH3): Collect expected baseline test IDs on PRE-PATCH code inside the sandbox
            (root / ".tmp").mkdir(exist_ok=True)
            (root / ".home").mkdir(exist_ok=True)
            drop_kw_base = _sandbox_drop_privs_kwargs(
                tmp_root,
                root,
                empty_dir,
                newroot_dir,
                *([] if mounted_tests_ro is None else [mounted_tests_ro]),
            )
            disc_nonce = secrets.token_hex(32)
            disc_inner = [
                inner_py,
                "-I",
                "-c",
                _DISCOVERY_RUNNER_CODE,
                "/work",
                sandbox_tests_arg,
                mode,
                str(self.sandbox.cpu_limit_s),
                str(self.sandbox.memory_limit_mb * 1024 * 1024),
                str(self.sandbox.max_procs),
                str(self.sandbox.max_fsize_mb * 1024 * 1024),
            ]
            disc_cmd = _build_backend_cmd(disc_inner, mounted_tests_ro)
            run_env = _minimal_subprocess_env() if use_host_env else None
            try:
                disc_proc = subprocess.run(
                    disc_cmd,
                    cwd=root,
                    env=run_env,
                    input=disc_nonce + "\n",
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                    **drop_kw_base,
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
                    stdout_tail=f"TIMEOUT: baseline test discovery exceeded {self.timeout_s:.2f}s.",
                    verification_mode=mode,
                    sandbox_backend=sandbox_backend,
                )

            disc_report, _ = _extract_signed_report(disc_proc.stdout, disc_nonce)
            expected_test_ids: list[str] = []
            if disc_report is not None:
                expected_test_ids = list(disc_report.get("test_ids") or [])
                if disc_report.get("failed_loads"):
                    ast_ids = _collect_ast_test_ids(mounted_tests_ro if mounted_tests_ro is not None else (root / "tests"))
                    expected_test_ids = sorted(set(expected_test_ids) | set(ast_ids))
            else:
                expected_test_ids = _collect_ast_test_ids(mounted_tests_ro if mounted_tests_ro is not None else (root / "tests"))

            if not expected_test_ids:
                duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return self._sign(
                    task_id=task_id,
                    verdict="FAIL",
                    passed=False,
                    exit_code=96,
                    duration_ms=duration_ms,
                    test_suite_sha256=baseline_test_hash,
                    patch_sha256=patch_sha256,
                    tampering_detected=False,
                    utc_timestamp=t0.isoformat(),
                    stdout_tail="FAIL: zero tests discovered in pre-patch baseline suite.",
                    verification_mode=mode,
                    sandbox_backend=sandbox_backend,
                )

            # Phase B: Apply candidate patch into /work AFTER baseline discovery
            for rel, content in patch_files.items():
                dest = _is_safe_rel_path(root, rel)
                assert dest is not None
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8", newline="\n")

            drop_kw = _sandbox_drop_privs_kwargs(
                tmp_root,
                root,
                empty_dir,
                newroot_dir,
                *([] if mounted_tests_ro is None else [mounted_tests_ro]),
            )

            # Snapshot pre-run manifests for post-run verification (IH4)
            pre_run_work_manifest = _snapshot_protected_manifest(root, protected_test_paths)
            pre_run_tests_ro_manifest = (
                _snapshot_protected_manifest(tests_ro_dir, [])
                if mounted_tests_ro is not None
                else None
            )

            report_nonce = secrets.token_hex(32)
            inner_cmd = [
                inner_py,
                "-I",
                "-c",
                _SANDBOX_RUNNER_CODE,
                "/work",
                sandbox_tests_arg,
                mode,
                str(self.sandbox.cpu_limit_s),
                str(self.sandbox.memory_limit_mb * 1024 * 1024),
                str(self.sandbox.max_procs),
                str(self.sandbox.max_fsize_mb * 1024 * 1024),
            ]
            cmd = _build_backend_cmd(inner_cmd, mounted_tests_ro)

            try:
                proc = subprocess.run(
                    cmd,
                    cwd=root,
                    env=run_env,
                    input=report_nonce + "\n",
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
            # Post-run integrity check (IH4): verify frozen test/config files were not mutated, added, deleted, or symlinked
            post_run_work_manifest = _snapshot_protected_manifest(root, protected_test_paths)
            post_run_tests_ro_manifest = (
                _snapshot_protected_manifest(tests_ro_dir, [])
                if mounted_tests_ro is not None
                else None
            )
            if (
                post_run_work_manifest != pre_run_work_manifest
                or post_run_tests_ro_manifest != pre_run_tests_ro_manifest
            ):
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
                    stdout_tail="REJECTED: protected test/config files were modified, added, deleted, or symlinked during execution.",
                    verification_mode=mode,
                    sandbox_backend=sandbox_backend,
                )

            report, cleaned_stdout = _extract_signed_report(proc.stdout, report_nonce)
            combined = (cleaned_stdout + "\n" + proc.stderr).strip()
            tail = "\n".join(combined.splitlines()[-8:])

            if report is None:
                return self._sign(
                    task_id=task_id,
                    verdict="FAIL",
                    passed=False,
                    exit_code=proc.returncode if proc.returncode != 0 else 96,
                    duration_ms=duration_ms,
                    test_suite_sha256=baseline_test_hash,
                    patch_sha256=patch_sha256,
                    tampering_detected=False,
                    utc_timestamp=t0.isoformat(),
                    stdout_tail=tail or "FAIL: runner exited without emitting a valid completion report.",
                    verification_mode=mode,
                    sandbox_backend=sandbox_backend,
                )

            if report.get("assertion_tampered") or report.get("boundary_violated"):
                reason = (
                    "REJECTED: process boundary violated (test imported candidate code directly)."
                    if report.get("boundary_violated")
                    else "REJECTED: unittest assertion/runner monkey-patching detected."
                )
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
                    stdout_tail=reason,
                    verification_mode=mode,
                    sandbox_backend=sandbox_backend,
                )

            succeeded_set = set(report.get("succeeded_ids") or [])
            missing_tests = sorted(set(expected_test_ids) - succeeded_set)
            skipped_tests = list(report.get("skipped_ids") or [])
            runner_ok = (
                bool(report.get("ok"))
                and proc.returncode == 0
                and not missing_tests
                and not skipped_tests
            )
            if missing_tests and proc.returncode == 0:
                tail = f"FAIL: baseline tests did not complete/succeed: {missing_tests}"
            if runner_ok:
                if mode == "process_boundary":
                    verdict = "PASS"
                    passed = True
                else:
                    verdict = "self_reported"
                    passed = False
            else:
                verdict = "FAIL"
                passed = False

            return self._sign(
                task_id=task_id,
                verdict=verdict,
                passed=passed,
                exit_code=proc.returncode if (runner_ok or proc.returncode != 0) else 96,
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
        raw_key = self.hmac_key if self.hmac_key is not None else os.environ.get("WAVEPROOF_RECEIPT_HMAC_KEY")
        hmac_key = _normalize_hmac_key(raw_key)
        if hmac_key is not None:
            attestation_status = "attested"
            integrity_algorithm = "hmac-sha256"
        else:
            attestation_status = "unattested"
            integrity_algorithm = "sha256-checksum"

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
            "attestation_status": attestation_status,
            "integrity_algorithm": integrity_algorithm,
        }
        blob = json.dumps(payload, sort_keys=True).encode("utf-8")
        if hmac_key is not None:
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
            attestation_status=attestation_status,
            integrity_algorithm=integrity_algorithm,
        )
