"""Vecteurs RFC 6979 sur NIST P-256 et signatures déjà commises.

Le vecteur publié est RFC 6979 section A.2.5 (ECDSA, courbe NIST P-256,
SHA-256, message « sample »). Les messages « test » et « abc » sont des
vecteurs du même procédé, figés ici et recoupés avec
`quarantine/supela_p256.py`. Un fichier CAVP NIST complet n'est pas embarqué.
Aucune clé humaine n'est inventée.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

from supela_auth_engine import verify_event_signature
from supela_p256 import (
    P256_N,
    _sign_digest_with_rfc6979_nonce,
    cryptography_runtime,
    keypair_from_private_int,
    sign_digest,
    verify_digest,
)
import cryptography

ROOT = Path(__file__).resolve().parent
RFC6979_D = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
RFC6979_R = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
RFC6979_S = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
RFC6979_QX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
RFC6979_QY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
GOVERNANCE_SIGNATURE = (
    "hUuErkRgvPjOpvCrEpOnNntL53NV43rSkaVhqFFQ6vFn9ri71Fx0EsF+l9YOyMguMDDFUKD2QBBSFuy059eLIg=="
)
FROZEN = {
    b"test": "8auwI1GDUc1x2IFWex6mY+0+/PbFEys1TyjTsLfTg2cBn0ETdCorFL0lkmtJxkkVXyZ+YNOBS0wMyEJQ5G8Agw==",
    b"abc": "0HILaQWeAp8gARAM2y7umRTX1oXgNYQxP4Z7yWN0CkIdU/4iTh46DzTmqw0Ccb9wsSAygU0+TpCTUrJMgrcQag==",
}


def _b64_rs(r: int, s: int) -> str:
    return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode("ascii")


def _load_quarantine():
    path = ROOT / "quarantine" / "supela_p256.py"
    spec = importlib.util.spec_from_file_location("supela_p256_stdlib_quarantine_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError("quarantine/supela_p256.py introuvable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class TestP256Library(unittest.TestCase):
    def test_rfc6979_a25_sample_low_s_and_public_key(self) -> None:
        keypair = keypair_from_private_int(RFC6979_D)
        self.assertEqual(keypair.public_x, RFC6979_QX)
        self.assertEqual(keypair.public_y, RFC6979_QY)
        digest = hashlib.sha256(b"sample").digest()
        low_s = P256_N - RFC6979_S
        self.assertGreater(RFC6979_S, P256_N // 2)
        self.assertLessEqual(low_s, P256_N // 2)
        expected = _b64_rs(RFC6979_R, low_s)
        produced = sign_digest(keypair, digest)
        self.assertEqual(produced, expected)
        pub = keypair.public_key_sec1_hex()
        self.assertTrue(verify_digest(pub, digest, expected))
        self.assertFalse(verify_digest(pub, digest, _b64_rs(RFC6979_R, RFC6979_S)))
        self.assertEqual(_sign_digest_with_rfc6979_nonce(keypair, digest), expected)

    def test_frozen_rfc6979_messages_match_quarantine(self) -> None:
        keypair = keypair_from_private_int(RFC6979_D)
        old = _load_quarantine()
        old_key = old.keypair_from_private_int(RFC6979_D)
        for message, expected in FROZEN.items():
            digest = hashlib.sha256(message).digest()
            produced = sign_digest(keypair, digest)
            self.assertEqual(produced, expected, message)
            self.assertEqual(old.sign_digest(old_key, digest), produced, message)
            self.assertTrue(verify_digest(keypair.public_key_sec1_hex(), digest, produced))

    def test_runtime_reports_backend_without_claiming_fips(self) -> None:
        pin = ""
        for line in (ROOT / "requirements.in").read_text(encoding="utf-8").splitlines():
            if line.startswith("cryptography=="):
                pin = line.split("==", 1)[1].strip()
        self.assertEqual(cryptography.__version__, pin)
        runtime = cryptography_runtime()
        self.assertEqual(runtime["library"], "cryptography")
        self.assertIn(
            runtime["signing_backend"],
            {"cryptography-deterministic", "rfc6979-nonce"},
        )
        self.assertTrue(runtime["openssl"].strip())
        self.assertNotIn("FIPS", runtime["openssl"].upper())

    def test_every_committed_event_signature_still_verifies(self) -> None:
        path = ROOT / "break_02_events.jsonl"
        events = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            # `scenario` est ajouté après la signature (run_break_02.py). Il n'est pas signé.
            event.pop("scenario", None)
            events.append(event)
        self.assertGreater(len(events), 0)
        for event in events:
            self.assertTrue(verify_event_signature(event), event.get("event_id"))

    def test_governance_signature_is_unchanged_and_not_verifiable_here(self) -> None:
        record = json.loads((ROOT / "GOVERNANCE_APPROVAL_RECORD.json").read_text(encoding="utf-8"))
        self.assertEqual(record["human_signature_b64"], GOVERNANCE_SIGNATURE)
        self.assertFalse((ROOT / "human_pki_public_chain.json").is_file())
        self.assertFalse(any(ROOT.rglob("human_pki_public_chain.json")))
        # Aucune clé publique n'est fabriquée pour faire passer cette signature.
        self.assertNotIn("public_key_sec1_hex", record)
