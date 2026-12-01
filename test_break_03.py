"""Suite adversariale BREAK-03 — Signatures ECDSA NIST P-256 réelles et séparation Provenance != Vérité."""
from __future__ import annotations

import base64
import copy
import unittest

from supela_auth_engine import (
    AuthorityLevel,
    AuthorityOriginBreach,
    DecisionState,
    ProofRecord,
    SupelaAuthorityEngine,
    compute_merkle_root,
    verify_event_records,
    verify_event_strict,
)
from supela_p256 import (
    P256_N,
    CryptographicIntegrityError,
    generate_p256_keypair,
    sign_canonical_json,
)


def _signed_sample_engine() -> SupelaAuthorityEngine:
    key_a = generate_p256_keypair()
    engine = SupelaAuthorityEngine(signer_keypair=key_a)
    engine.register_proof(
        ProofRecord(
            proof_id="P1",
            authority=AuthorityLevel.RATIFIEE,
            admissible=True,
            bound_subjects=frozenset({"C1"}),
        ),
        producer="supela.break03",
    )
    engine.create_conclusion("C1", ["P1"])
    engine.transition("C1", DecisionState.EVALUEE, producer="supela.break03")
    engine.transition("C1", DecisionState.AUTORISEE, AuthorityLevel.TESTEE, producer="supela.break03")
    engine.transition("C1", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE, producer="supela.break03")
    return engine


class TestBreak03CryptographicAdversarial(unittest.TestCase):
    """5 vecteurs adversariaux BREAK-03 sur signatures ECDSA P-256 réelles (zéro mock)."""

    def test_break_03_1_forged_null_truncated_and_high_s_signatures_rejected(self) -> None:
        engine = _signed_sample_engine()
        pub_a = engine.signer_public_key_sec1
        assert pub_a is not None
        base_ev = copy.deepcopy(engine.events[-1])

        # 1) Signature nulle ou vide
        for bad_sig in (None, "", "   "):
            ev = copy.deepcopy(base_ev)
            ev["signature"] = bad_sig
            with self.assertRaises(CryptographicIntegrityError) as ctx:
                verify_event_strict(ev, pub_a)
            self.assertEqual(ctx.exception.reason, "SIGNATURE_MISSING")

        # 2) Signature nulle 64 octets, tronquée ou base64 invalide
        for forged in (
            base64.b64encode(b"\x00" * 64).decode("ascii"),
            base64.b64encode(b"\x01" * 32).decode("ascii"),
            "not-valid-base64!!!",
        ):
            ev = copy.deepcopy(base_ev)
            ev["signature"] = forged
            with self.assertRaises(CryptographicIntegrityError) as ctx:
                verify_event_strict(ev, pub_a)
            self.assertEqual(ctx.exception.reason, "INVALID_SIGNATURE")

        # 3) Malléabilité BIP-62 high-S : (r, N - s) doit être rejeté
        raw = base64.b64decode(base_ev["signature"])
        r_bytes = raw[:32]
        s_val = int.from_bytes(raw[32:], "big")
        high_s = (P256_N - s_val).to_bytes(32, "big")
        ev_high_s = copy.deepcopy(base_ev)
        ev_high_s["signature"] = base64.b64encode(r_bytes + high_s).decode("ascii")
        with self.assertRaises(CryptographicIntegrityError) as ctx:
            verify_event_strict(ev_high_s, pub_a)
        self.assertEqual(ctx.exception.reason, "INVALID_SIGNATURE")

    def test_break_03_2_payload_tampering_detected(self) -> None:
        engine = _signed_sample_engine()
        pub_a = engine.signer_public_key_sec1
        assert pub_a is not None
        events = [copy.deepcopy(e) for e in engine.events]

        # Altération post-signature de champs critiques
        mutations = [
            ("recomputed_authority", 1),
            ("timestamp", "2099-01-01T00:00:00Z"),
            ("reason", "FORGED_REASON"),
            ("previous_event_id", "00000000-0000-4000-8000-000000000000"),
        ]
        for field, new_val in mutations:
            tampered = copy.deepcopy(events[-1])
            tampered[field] = new_val
            with self.assertRaises(CryptographicIntegrityError) as ctx:
                verify_event_strict(tampered, pub_a)
            self.assertEqual(ctx.exception.reason, "INVALID_SIGNATURE")

        bad_chain = copy.deepcopy(events)
        bad_chain[-1]["recomputed_authority"] = 0
        self.assertFalse(verify_event_records(bad_chain, expected_public_key_sec1=pub_a, require_signatures=True))

    def test_break_03_3_key_substitution_rejected(self) -> None:
        engine = _signed_sample_engine()
        pub_a = engine.signer_public_key_sec1
        assert pub_a is not None
        key_b = generate_p256_keypair()

        # Cas A : événement signé avec K_B et provenance déclarant K_B, vérifié contre K_A
        ev_b = copy.deepcopy(engine.events[-1])
        ev_b["provenance"]["signer_public_key_sec1"] = key_b.public_key_sec1_hex()
        ev_b["provenance"]["signer_key_fingerprint"] = key_b.key_fingerprint()
        signable = copy.deepcopy(ev_b)
        signable["signature"] = None
        ev_b["signature"] = sign_canonical_json(key_b, signable)

        with self.assertRaises(CryptographicIntegrityError) as ctx:
            verify_event_strict(ev_b, pub_a)
        self.assertEqual(ctx.exception.reason, "KEY_MISMATCH")

        # Cas B : événement signé avec K_B tout en usurpant l'identité K_A dans provenance
        ev_spoof = copy.deepcopy(engine.events[-1])
        signable_spoof = copy.deepcopy(ev_spoof)
        signable_spoof["signature"] = None
        ev_spoof["signature"] = sign_canonical_json(key_b, signable_spoof)

        with self.assertRaises(CryptographicIntegrityError) as ctx2:
            verify_event_strict(ev_spoof, pub_a)
        self.assertEqual(ctx2.exception.reason, "INVALID_SIGNATURE")

    def test_break_03_4_chain_tampering_and_merkle_root_divergence(self) -> None:
        engine = _signed_sample_engine()
        pub_a = engine.signer_public_key_sec1
        assert pub_a is not None
        original = list(engine.events)
        self.assertTrue(verify_event_records(original, expected_public_key_sec1=pub_a, require_signatures=True))
        root_orig = compute_merkle_root(original)

        # Suppression d'un événement intermédiaire -> rupture du chaînage previous_event_id et Merkle différent
        dropped = [original[0], original[2]]
        self.assertFalse(verify_event_records(dropped, expected_public_key_sec1=pub_a, require_signatures=True))
        self.assertNotEqual(compute_merkle_root(dropped), root_orig)

        # Permutation de deux événements -> rupture de chaîne
        swapped = list(original)
        swapped[1], swapped[2] = swapped[2], swapped[1]
        self.assertFalse(verify_event_records(swapped, expected_public_key_sec1=pub_a, require_signatures=True))

    def test_break_03_5_valid_signature_does_not_bypass_auth_01_epistemic_separation(self) -> None:
        """Une signature P-256 valide prouve la provenance, jamais la vérité ni l'autorité."""
        engine = SupelaAuthorityEngine(signer_keypair=generate_p256_keypair())
        pub = engine.signer_public_key_sec1
        assert pub is not None

        # Preuve de niveau TESTEE et autre preuve inadmissible
        engine.register_proof(
            ProofRecord(
                proof_id="P_TESTED",
                authority=AuthorityLevel.TESTEE,
                admissible=True,
                bound_subjects=frozenset({"C_SEP"}),
            )
        )
        engine.create_conclusion("C_SEP", ["P_TESTED"])
        engine.transition("C_SEP", DecisionState.EVALUEE)
        engine.transition("C_SEP", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.TESTEE)

        # L'événement précédent possède une signature ECDSA P-256 authentique et valide
        last_hash = verify_event_strict(engine.events[-1], pub)
        self.assertEqual(len(last_hash), 64)

        # Pourtant la promotion vers RATIFIEE échoue en AUTH-01 car la preuve ne vaut que TESTEE
        with self.assertRaises(AuthorityOriginBreach):
            engine.transition("C_SEP", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)
        self.assertEqual(engine.get_conclusion("C_SEP").state, DecisionState.AUTORISEE)
        self.assertTrue(engine.verify_event_chain(require_signatures=True))


if __name__ == "__main__":
    unittest.main()
