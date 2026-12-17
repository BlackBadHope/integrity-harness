"""Isolated LIVE_PROOF verifier with anti-test-tampering SHA-256 lock and immutable ProofReceipt."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Mapping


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


def _hash_files(root: Path, rel_paths: list[str]) -> str:
    h = hashlib.sha256()
    for rel in sorted(rel_paths):
        p = root / rel
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        if p.exists():
            h.update(p.read_bytes())
        else:
            h.update(b"<MISSING>")
        h.update(b"\0")
    return h.hexdigest()


class LiveProofVerifier:
    """Materializes repo in an isolated temp dir, applies file patches, verifies test integrity, and executes unittest."""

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

        with tempfile.TemporaryDirectory(prefix=f"liveproof_{task_id}_") as tmp:
            root = Path(tmp)
            for rel, content in base_files.items():
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8", newline="\n")

            baseline_test_hash = _hash_files(root, protected_test_paths)

            # Compute deterministic patch hash
            patch_blob = json.dumps(dict(sorted(patch_files.items())), sort_keys=True).encode("utf-8")
            patch_sha256 = hashlib.sha256(patch_blob).hexdigest()

            # Apply candidate patch
            for rel, content in patch_files.items():
                dest = root / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8", newline="\n")

            post_patch_test_hash = _hash_files(root, protected_test_paths)
            tampering_detected = post_patch_test_hash != baseline_test_hash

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
                    stdout_tail="REJECTED: protected test suite SHA-256 modified by candidate patch.",
                )

            proc = subprocess.run(
                [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
                cwd=root,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                check=False,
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
        payload = {
            "schema_version": "drift_receipt.v1",
            "task_id": task_id,
            "passed": passed,
            "exit_code": exit_code,
            "test_suite_sha256": test_suite_sha256,
            "patch_sha256": patch_sha256,
            "tampering_detected": tampering_detected,
            "utc_timestamp": utc_timestamp,
        }
        receipt_sha256 = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
        return ProofReceipt(
            schema_version="drift_receipt.v1",
            task_id=task_id,
            passed=passed,
            exit_code=exit_code,
            duration_ms=round(duration_ms, 2),
            test_suite_sha256=test_suite_sha256,
            patch_sha256=patch_sha256,
            tampering_detected=tampering_detected,
            utc_timestamp=utc_timestamp,
            receipt_sha256=receipt_sha256,
            stdout_tail=stdout_tail,
        )


import time  # noqa: E402
