"""Isolated LIVE_PROOF verifier with anti-test-tampering SHA-256 lock and ProofReceipt integrity."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Mapping


_ISOLATED_RUNNER_CODE = (
    "import os, sys, unittest; "
    "root = sys.argv[1]; "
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

    def to_dict(self) -> dict:
        return asdict(self)


def _canonical_receipt_payload(receipt: Mapping[str, object]) -> dict[str, object]:
    return {
        "schema_version": receipt["schema_version"],
        "task_id": receipt["task_id"],
        "passed": receipt["passed"],
        "exit_code": receipt["exit_code"],
        "duration_ms": receipt["duration_ms"],
        "test_suite_sha256": receipt["test_suite_sha256"],
        "patch_sha256": receipt["patch_sha256"],
        "tampering_detected": receipt["tampering_detected"],
        "utc_timestamp": receipt["utc_timestamp"],
        "stdout_tail": receipt["stdout_tail"],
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
    keep_keys = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TMP", "TEMP")
    env: dict[str, str] = {k: os.environ[k] for k in keep_keys if k in os.environ}
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    return env


class LiveProofVerifier:
    """Materializes repo in an isolated temp dir, enforces path containment & test integrity, and runs unittest -I."""

    def __init__(self, timeout_s: float = 30.0) -> None:
        self.timeout_s = timeout_s

    def verify(
        self,
        task_id: str,
        base_files: Mapping[str, str],
        patch_files: Mapping[str, str],
        protected_test_paths: list[str],
    ) -> ProofReceipt:
        t0 = datetime.now(timezone.utc)
        start_ns = time.perf_counter_ns()
        patch_blob = json.dumps(dict(sorted(patch_files.items())), sort_keys=True).encode("utf-8")
        patch_sha256 = hashlib.sha256(patch_blob).hexdigest()

        with tempfile.TemporaryDirectory(prefix=f"liveproof_{task_id}_") as tmp:
            root = Path(tmp)
            for rel, content in base_files.items():
                dest = _is_safe_rel_path(root, rel)
                if dest is None:
                    duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                    return self._sign(
                        task_id=task_id,
                        passed=False,
                        exit_code=98,
                        duration_ms=duration_ms,
                        test_suite_sha256="0" * 64,
                        patch_sha256=patch_sha256,
                        tampering_detected=True,
                        utc_timestamp=t0.isoformat(),
                        stdout_tail=f"REJECTED: base file path escapes sandbox root: {rel}",
                    )
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8", newline="\n")

            baseline_test_paths = _collect_test_paths(root, protected_test_paths)
            baseline_test_hash = _hash_files(root, baseline_test_paths)

            # Validate ALL candidate patch paths before writing any file
            for rel in patch_files:
                if _is_safe_rel_path(root, rel) is None:
                    duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                    return self._sign(
                        task_id=task_id,
                        passed=False,
                        exit_code=98,
                        duration_ms=duration_ms,
                        test_suite_sha256=baseline_test_hash,
                        patch_sha256=patch_sha256,
                        tampering_detected=True,
                        utc_timestamp=t0.isoformat(),
                        stdout_tail=f"REJECTED: candidate patch path escapes sandbox root: {rel}",
                    )

            # Apply candidate patch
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
                    passed=False,
                    exit_code=99,
                    duration_ms=duration_ms,
                    test_suite_sha256=baseline_test_hash,
                    patch_sha256=patch_sha256,
                    tampering_detected=True,
                    utc_timestamp=t0.isoformat(),
                    stdout_tail="REJECTED: protected or discovered test suite modified/extended by candidate patch.",
                )

            try:
                proc = subprocess.run(
                    [sys.executable, "-I", "-c", _ISOLATED_RUNNER_CODE, str(root.resolve())],
                    cwd=root,
                    env=_minimal_subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_s,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
                return self._sign(
                    task_id=task_id,
                    passed=False,
                    exit_code=124,
                    duration_ms=duration_ms,
                    test_suite_sha256=baseline_test_hash,
                    patch_sha256=patch_sha256,
                    tampering_detected=False,
                    utc_timestamp=t0.isoformat(),
                    stdout_tail=f"TIMEOUT: verification exceeded {self.timeout_s:.2f}s.",
                )

            duration_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            combined = (proc.stdout + "\n" + proc.stderr).strip()
            tail = "\n".join(combined.splitlines()[-8:])
            return self._sign(
                task_id=task_id,
                passed=(proc.returncode == 0),
                exit_code=proc.returncode,
                duration_ms=duration_ms,
                test_suite_sha256=baseline_test_hash,
                patch_sha256=patch_sha256,
                tampering_detected=False,
                utc_timestamp=t0.isoformat(),
                stdout_tail=tail,
            )

    @staticmethod
    def _sign(
        *,
        task_id: str,
        passed: bool,
        exit_code: int,
        duration_ms: float,
        test_suite_sha256: str,
        patch_sha256: str,
        tampering_detected: bool,
        utc_timestamp: str,
        stdout_tail: str,
    ) -> ProofReceipt:
        rounded_ms = round(duration_ms, 2)
        payload = {
            "schema_version": "drift_receipt.v1",
            "task_id": task_id,
            "passed": passed,
            "exit_code": exit_code,
            "duration_ms": rounded_ms,
            "test_suite_sha256": test_suite_sha256,
            "patch_sha256": patch_sha256,
            "tampering_detected": tampering_detected,
            "utc_timestamp": utc_timestamp,
            "stdout_tail": stdout_tail,
        }
        blob = json.dumps(payload, sort_keys=True).encode("utf-8")
        hmac_key = os.environ.get("WAVEPROOF_RECEIPT_HMAC_KEY")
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
        )
