"""IH5: Receipt integrity tests (keyless=checksum/unattested, keyed=attested HMAC-SHA256, forgery rejected)."""
from __future__ import annotations

import hashlib
import hmac
import json
import unittest

from waveproof.live_proof import (
    LiveProofVerifier,
    SandboxConfig,
    _canonical_receipt_payload,
    verify_receipt_attestation,
    verify_receipt_checksum,
    verify_receipt_integrity,
)


def _sample_receipt(hmac_key: str | None = None):
    base = {
        "app.py": "VAL = 1\n",
        "tests/test_app.py": "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
    }
    return LiveProofVerifier(
        sandbox=SandboxConfig(backend="none"),
        hmac_key=hmac_key,
    ).verify("IH5-TASK", base, {}, ["tests/test_app.py"])


class TestIH5ReceiptAttestation(unittest.TestCase):
    def test_keyless_receipt_is_checksum_unattested_and_fails_integrity_attestation(self):
        receipt = _sample_receipt(hmac_key=None)
        data = receipt.to_dict()
        self.assertEqual(receipt.attestation_status, "unattested")
        self.assertEqual(receipt.integrity_algorithm, "sha256-checksum")
        self.assertTrue(verify_receipt_checksum(data))
        self.assertFalse(verify_receipt_integrity(data))
        self.assertTrue(verify_receipt_integrity(data, allow_unattested=True))

    def test_attack_forged_task_id_and_passed_with_recomputed_sha256_rejected(self):
        receipt = _sample_receipt(hmac_key="server-secret-key")
        forged = receipt.to_dict()
        forged["task_id"] = "FORGED-TASK-ID"
        forged["passed"] = True
        forged["verdict"] = "PASS"
        forged["exit_code"] = 0
        blob = json.dumps(_canonical_receipt_payload(forged), sort_keys=True).encode("utf-8")
        forged["receipt_sha256"] = hashlib.sha256(blob).hexdigest()

        self.assertFalse(verify_receipt_integrity(forged))
        self.assertFalse(verify_receipt_integrity(forged, hmac_key="server-secret-key"))
        self.assertFalse(verify_receipt_attestation(forged, "server-secret-key"))

    def test_attack_downgrade_attested_to_unattested_recomputed_sha256_rejected(self):
        receipt = _sample_receipt(hmac_key="server-secret-key")
        downgraded = receipt.to_dict()
        downgraded["task_id"] = "FORGED-DOWNGRADE"
        downgraded["passed"] = True
        downgraded["verdict"] = "PASS"
        downgraded["attestation_status"] = "unattested"
        downgraded["integrity_algorithm"] = "sha256-checksum"
        blob = json.dumps(_canonical_receipt_payload(downgraded), sort_keys=True).encode("utf-8")
        downgraded["receipt_sha256"] = hashlib.sha256(blob).hexdigest()

        self.assertFalse(verify_receipt_integrity(downgraded))
        self.assertFalse(verify_receipt_integrity(downgraded, hmac_key="server-secret-key"))
        self.assertFalse(verify_receipt_attestation(downgraded, "server-secret-key"))

    def test_attack_resign_with_wrong_hmac_key_rejected(self):
        receipt = _sample_receipt(hmac_key="real-server-key")
        forged = receipt.to_dict()
        forged["passed"] = True
        forged["verdict"] = "PASS"
        blob = json.dumps(_canonical_receipt_payload(forged), sort_keys=True).encode("utf-8")
        forged["receipt_sha256"] = hmac.new(b"attacker-key", blob, hashlib.sha256).hexdigest()

        self.assertFalse(verify_receipt_integrity(forged, hmac_key="real-server-key"))
        self.assertFalse(verify_receipt_attestation(forged, "real-server-key"))

    def test_attested_receipt_validates_with_key_and_rejects_field_mutations_or_missing_keys(self):
        key = "strict-hmac-key"
        receipt = _sample_receipt(hmac_key=key)
        data = receipt.to_dict()
        self.assertEqual(receipt.attestation_status, "attested")
        self.assertEqual(receipt.integrity_algorithm, "hmac-sha256")
        self.assertTrue(verify_receipt_integrity(data, hmac_key=key))
        self.assertTrue(verify_receipt_attestation(data, key))
        self.assertFalse(verify_receipt_integrity(data))
        self.assertFalse(verify_receipt_checksum(data))

        for field, bad_val in (
            ("verdict", "PASS"),
            ("sandbox_backend", "bwrap"),
            ("verification_mode", "process_boundary"),
            ("tampering_detected", True),
            ("stdout_tail", "tampered"),
        ):
            mutated = dict(data)
            mutated[field] = bad_val
            self.assertFalse(verify_receipt_integrity(mutated, hmac_key=key), field)

        incomplete = dict(data)
        del incomplete["verdict"]
        self.assertFalse(verify_receipt_integrity(incomplete, hmac_key=key))

    def test_empty_or_whitespace_hmac_key_cannot_attest(self):
        for empty_key in ("", "   "):
            r = _sample_receipt(hmac_key=empty_key)
            self.assertEqual(r.attestation_status, "unattested")
            self.assertEqual(r.integrity_algorithm, "sha256-checksum")
            self.assertFalse(verify_receipt_attestation(r.to_dict(), empty_key))
            self.assertFalse(verify_receipt_integrity(r.to_dict(), hmac_key=empty_key))


if __name__ == "__main__":
    unittest.main()
