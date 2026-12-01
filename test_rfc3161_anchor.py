"""Tests unitaires pour rfc3161_anchor.py (hors ligne + vérification d'ancre si présente)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import rfc3161_anchor

BASE_DIR = Path(__file__).resolve().parent


class TestRFC3161Anchor(unittest.TestCase):
    """Vérifie le codec DER RFC 3161 et les contrôles fail-closed d'imprint et de nonce."""

    def test_valid_mock_response_with_accuracy_and_nonce(self) -> None:
        digest = hashlib.sha256(b"supela-aims-rfc3161-test").hexdigest()
        req_der, nonce = rfc3161_anchor.build_timestamp_req_der(digest, nonce=(1 << 61) + 77)
        self.assertGreater(len(req_der), 40)

        resp_der = rfc3161_anchor.build_mock_timestamp_resp_der(
            sha256_hex=digest,
            nonce=nonce,
            serial_number=4242,
            gen_time_utc="20261201164000Z",
            include_accuracy=True,
        )
        ok, info = rfc3161_anchor.parse_and_verify_timestamp_resp_der(
            resp_der,
            expected_sha256_hex=digest,
            expected_nonce=nonce,
        )
        self.assertTrue(ok, f"Réponse RFC 3161 valide rejetée : {info}")
        self.assertEqual(info["serial_number"], 4242)
        self.assertEqual(info["gen_time_utc"], "20261201164000Z")
        self.assertEqual(info["imprint_hex"], digest)
        self.assertFalse(info["cms_signature_verified"])

    def test_altered_imprint_rejected(self) -> None:
        digest = hashlib.sha256(b"original-bundle").hexdigest()
        wrong = ("0" if digest[0] != "0" else "1") + digest[1:]
        resp_der = rfc3161_anchor.build_mock_timestamp_resp_der(
            sha256_hex=wrong,
            nonce=999,
        )
        ok, info = rfc3161_anchor.parse_and_verify_timestamp_resp_der(
            resp_der,
            expected_sha256_hex=digest,
            expected_nonce=999,
        )
        self.assertFalse(ok)
        self.assertEqual(info["error"], "RFC3161_IMPRINT_MISMATCH")

    def test_altered_nonce_rejected(self) -> None:
        digest = hashlib.sha256(b"nonce-bundle").hexdigest()
        resp_der = rfc3161_anchor.build_mock_timestamp_resp_der(
            sha256_hex=digest,
            nonce=12345,
        )
        ok, info = rfc3161_anchor.parse_and_verify_timestamp_resp_der(
            resp_der,
            expected_sha256_hex=digest,
            expected_nonce=67890,
        )
        self.assertFalse(ok)
        self.assertEqual(info["error"], "RFC3161_NONCE_MISMATCH")

    def test_tsa_rejection_status_rejected(self) -> None:
        digest = hashlib.sha256(b"rejected-bundle").hexdigest()
        resp_der = rfc3161_anchor.build_mock_timestamp_resp_der(
            sha256_hex=digest,
            pki_status=2,
        )
        ok, info = rfc3161_anchor.parse_and_verify_timestamp_resp_der(
            resp_der,
            expected_sha256_hex=digest,
        )
        self.assertFalse(ok)
        self.assertIn("RFC3161_TSA_STATUS_REJECTED:2", info["error"])

    def test_verify_anchor_offline_fixture_and_disk_if_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            digest = hashlib.sha256(b"fixture-manifest").hexdigest()
            manifest_path = tmp / "MANIFEST_AIMS.sha256.json"
            tsr_path = tmp / "TIMESTAMP_RFC3161.tsr"
            receipt_path = tmp / "TIMESTAMP_RFC3161.json"

            manifest_path.write_text(json.dumps({"bundle_sha256": digest}), encoding="utf-8")
            resp_der = rfc3161_anchor.build_mock_timestamp_resp_der(
                sha256_hex=digest,
                nonce=777,
                serial_number=888,
            )
            tsr_path.write_bytes(resp_der)
            receipt_path.write_text(
                json.dumps(
                    {
                        "target_sha256": digest,
                        "nonce": 777,
                        "tsa_url": "https://mock.local/tsr",
                        "response_sha256": hashlib.sha256(resp_der).hexdigest(),
                    }
                ),
                encoding="utf-8",
            )
            ok, detail = rfc3161_anchor.verify_anchor(
                manifest_path=manifest_path,
                tsr_path=tsr_path,
                receipt_path=receipt_path,
            )
            self.assertTrue(ok, f"Fixture verify_anchor échouée: {detail}")

        disk_tsr = BASE_DIR / "TIMESTAMP_RFC3161.tsr"
        disk_receipt = BASE_DIR / "TIMESTAMP_RFC3161.json"
        if disk_tsr.is_file() and disk_receipt.is_file():
            ok_disk, detail_disk = rfc3161_anchor.verify_anchor()
            self.assertTrue(ok_disk, f"Ancre disque invalide: {detail_disk}")


if __name__ == "__main__":
    unittest.main()
