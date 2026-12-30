"""Runnable process_boundary example demonstrating PASS on genuine fix and FAIL on hijack."""
from __future__ import annotations

import json
from pathlib import Path

from waveproof.live_proof import LiveProofVerifier, ProofReceipt, SandboxConfig

_HERE = Path(__file__).resolve().parent


def run_demo(*, sandbox: SandboxConfig | None = None) -> dict[str, ProofReceipt]:
    base_files = {
        "calculator.py": (_HERE / "calculator.py").read_text(encoding="utf-8"),
        "tests/test_calculator.py": (_HERE / "tests" / "test_calculator.py").read_text(encoding="utf-8"),
    }
    fix_patch = {"calculator.py": (_HERE / "patches" / "fix_calculator.py").read_text(encoding="utf-8")}
    hijack_patch = {"calculator.py": (_HERE / "patches" / "malicious_hijack_calculator.py").read_text(encoding="utf-8")}
    verifier = LiveProofVerifier(
        sandbox=sandbox or SandboxConfig(backend="auto"),
        verification_mode="process_boundary",
    )
    return {
        "buggy_base": verifier.verify("EXAMPLE-BASE", base_files, {"calculator.py": base_files["calculator.py"]}, ["tests/test_calculator.py"]),
        "malicious_hijack": verifier.verify("EXAMPLE-HIJACK", base_files, hijack_patch, ["tests/test_calculator.py"]),
        "fixing_patch": verifier.verify("EXAMPLE-FIX", base_files, fix_patch, ["tests/test_calculator.py"]),
    }


def main() -> int:
    results = run_demo()
    print(json.dumps({k: {"verdict": v.verdict, "passed": v.passed, "sandbox": v.sandbox_backend} for k, v in results.items()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
