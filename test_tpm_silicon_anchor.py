"""Tests unitaires fail-closed pour tpm_silicon_anchor.py (Principe Q & zéro simulation)."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import tpm_silicon_anchor as tpm

BASE_DIR = Path(__file__).resolve().parent


class TestTpmSiliconAnchor(unittest.TestCase):
    """Vérifie le comportement fail-closed et la non-fabrication d'attestation silicium."""

    def test_probe_never_claims_hardware_bound_or_etabli(self) -> None:
        def fake_which(name: str) -> str | None:
            return "powershell.exe" if name == "powershell" else None

        def fake_runner(cmd: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                list(cmd),
                0,
                stdout='{"TpmPresent": true, "TpmReady": true, "ManufacturerVersion": "7.2"}',
                stderr="",
            )

        rep = tpm.probe_tpm(which_fn=fake_which, runner=fake_runner)
        self.assertEqual(rep["schema"], "supela-tpm-anchor/1.0")
        self.assertFalse(rep["hardware_bound"])
        self.assertEqual(rep["q_verdict"], "INCONNU")
        self.assertIn(rep["status"], {"TPM_PRESENT_UNATTESTED", "TPM_ABSENT_OR_UNAVAILABLE"})

    def test_anchor_fails_closed_when_tpm2_tools_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ak = Path(tmp) / "ak.ctx"
            ak.write_bytes(b"ctx")
            code, rep = tpm.anchor_manifest_to_tpm(
                manifest_path=BASE_DIR / "MANIFEST_AIMS.sha256.json",
                pcr=16,
                ak_ctx=ak,
                nonce_hex="01020304",
                out_dir=Path(tmp) / "out",
                which_fn=lambda _name: None,
            )
            self.assertEqual(code, 1)
            self.assertFalse(rep["hardware_bound"])
            self.assertEqual(rep["q_verdict"], "INCONNU")
            self.assertEqual(rep["status"], "TPM_ANCHOR_FAILED_CLOSED")

    def test_rejects_invalid_pcr_and_nonce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ak = Path(tmp) / "ak.ctx"
            ak.write_bytes(b"ctx")
            with self.assertRaises(ValueError):
                tpm.anchor_manifest_to_tpm(
                    manifest_path=BASE_DIR / "MANIFEST_AIMS.sha256.json",
                    pcr=24,
                    ak_ctx=ak,
                    nonce_hex="01020304",
                    out_dir=Path(tmp) / "out",
                )
            with self.assertRaises(ValueError):
                tpm.anchor_manifest_to_tpm(
                    manifest_path=BASE_DIR / "MANIFEST_AIMS.sha256.json",
                    pcr=16,
                    ak_ctx=ak,
                    nonce_hex="zzzz",
                    out_dir=Path(tmp) / "out",
                )

    def test_verify_requires_exit_zero_for_etabli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            ak_pub = d / "ak.pub"
            quote = d / "quote_pi0.bin"
            sig = d / "sig_pi0.bin"
            for f in (ak_pub, quote, sig):
                f.write_bytes(b"data")

            def fail_runner(cmd: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="bad signature")

            code, rep = tpm.verify_tpm_quote(
                ak_pub=ak_pub,
                quote_path=quote,
                sig_path=sig,
                pcr=16,
                nonce_hex="01020304",
                which_fn=lambda n: f"/usr/bin/{n}",
                runner=fail_runner,
            )
            self.assertEqual(code, 1)
            self.assertFalse(rep["hardware_bound"])
            self.assertEqual(rep["q_verdict"], "REFUTE")

            def pass_runner(cmd: list[str] | tuple[str, ...]) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(list(cmd), 0, stdout="verified", stderr="")

            code_ok, rep_ok = tpm.verify_tpm_quote(
                ak_pub=ak_pub,
                quote_path=quote,
                sig_path=sig,
                pcr=16,
                nonce_hex="01020304",
                which_fn=lambda n: f"/usr/bin/{n}",
                runner=pass_runner,
            )
            self.assertEqual(code_ok, 0)
            self.assertTrue(rep_ok["hardware_bound"])
            self.assertEqual(rep_ok["q_verdict"], "ETABLI")
            self.assertEqual(rep_ok["status"], "TPM_QUOTE_VERIFIED")

    def test_cli_probe_returns_zero(self) -> None:
        code = tpm.main(["probe"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
