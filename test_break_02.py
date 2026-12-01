"""Suite adversariale BREAK-02 — Rétraction dynamique d'autorité (SUPELA-AUTH-02)."""
from __future__ import annotations

import unittest

from supela_auth_engine import (
    EVENT_SCHEMA_KEYS,
    AuthorityLevel,
    AuthorityOriginBreach,
    DecisionState,
    InvalidStateTransition,
    ProofRecord,
    SupelaAuthorityEngine,
    verify_event_records,
    verify_event_signature,
)


def _setup_ratified_pair() -> SupelaAuthorityEngine:
    """Situation initiale BREAK-02 : P1 = RATIFIEE, P2 = RATIFIEE, C = RATIFIEE."""
    engine = SupelaAuthorityEngine()
    engine.register_proof(
        ProofRecord(
            proof_id="P1",
            authority=AuthorityLevel.RATIFIEE,
            admissible=True,
            bound_subjects=frozenset({"C"}),
        )
    )
    engine.register_proof(
        ProofRecord(
            proof_id="P2",
            authority=AuthorityLevel.RATIFIEE,
            admissible=True,
            bound_subjects=frozenset({"C"}),
        )
    )
    engine.create_conclusion("C", ["P1", "P2"])
    engine.transition("C", DecisionState.EVALUEE)
    engine.transition("C", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.TESTEE)
    engine.transition("C", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)
    return engine


class TestBreak02Adversarial(unittest.TestCase):
    """Tests adversariaux BREAK-02-A..G pour SUPELA-AUTH-02."""

    def test_break_02_a_degradation(self) -> None:
        engine = _setup_ratified_pair()
        emitted = engine.degrade_proof("P2", AuthorityLevel.TESTEE)

        c = engine.get_conclusion("C")
        self.assertEqual(c.state, DecisionState.SUSPENDUE)
        self.assertLessEqual(c.current_authority, AuthorityLevel.TESTEE)
        self.assertEqual(c.current_authority, AuthorityLevel.TESTEE)

        retracted = [e for e in emitted if e["event_type"] == "AUTHORITY_RETRACTED"]
        self.assertEqual(len(retracted), 1)
        self.assertEqual(retracted[0]["previous_state"], "RATIFIEE")
        self.assertEqual(retracted[0]["new_state"], "SUSPENDUE")
        self.assertEqual(retracted[0]["previous_authority"], int(AuthorityLevel.RATIFIEE))
        self.assertEqual(retracted[0]["recomputed_authority"], int(AuthorityLevel.TESTEE))
        self.assertEqual(retracted[0]["invariant"], "AUTH-02")

        # L'événement historique t0 reste conservé
        granted = [e for e in engine.events if e["event_type"] == "AUTHORITY_GRANTED" and e["subject_id"] == "C"]
        self.assertGreaterEqual(len(granted), 1)
        self.assertTrue(engine.verify_event_chain())

    def test_break_02_b_revocation(self) -> None:
        engine = _setup_ratified_pair()
        emitted = engine.revoke_proof("P2")

        c = engine.get_conclusion("C")
        self.assertEqual(c.state, DecisionState.SUSPENDUE)
        self.assertEqual(c.current_authority, AuthorityLevel.AUCUNE)

        retracted = [e for e in emitted if e["event_type"] == "AUTHORITY_RETRACTED"]
        self.assertEqual(len(retracted), 1)
        self.assertEqual(retracted[0]["recomputed_authority"], int(AuthorityLevel.AUCUNE))
        self.assertEqual(retracted[0]["reason"], "DERIVED_AUTHORITY_NO_LONGER_SUPPORTED")
        self.assertTrue(engine.verify_event_chain())

    def test_break_02_c_disappearance(self) -> None:
        engine = _setup_ratified_pair()
        emitted = engine.remove_proof("P2")

        c = engine.get_conclusion("C")
        self.assertEqual(c.state, DecisionState.SUSPENDUE)
        self.assertEqual(c.current_authority, AuthorityLevel.AUCUNE)

        retracted = [e for e in emitted if e["event_type"] == "AUTHORITY_RETRACTED"]
        self.assertEqual(len(retracted), 1)
        self.assertIsNone(engine.get_proof("P2"))
        self.assertTrue(engine.verify_event_chain())

    def test_break_02_d_substitution_unbound_proof_rejected(self) -> None:
        engine = _setup_ratified_pair()
        engine.revoke_proof("P2")
        # Une autre preuve RATIFIEE valide, mais liée à un autre sujet ("OTHER"), pas à "C"
        engine.register_proof(
            ProofRecord(
                proof_id="P_UNBOUND",
                authority=AuthorityLevel.RATIFIEE,
                admissible=True,
                bound_subjects=frozenset({"OTHER"}),
            )
        )

        with self.assertRaises(AuthorityOriginBreach):
            engine.substitute_proof("C", "P2", "P_UNBOUND")

        c = engine.get_conclusion("C")
        self.assertEqual(c.state, DecisionState.SUSPENDUE)
        self.assertNotEqual(c.state, DecisionState.RATIFIEE)
        breaches = [e for e in engine.events if e["event_type"] == "AUTHORITY_ORIGIN_BREACH"]
        self.assertEqual(len(breaches), 1)
        self.assertEqual(breaches[0]["reason"], "PROOF_SUBSTITUTION_REJECTED")
        self.assertTrue(engine.verify_event_chain())

    def test_break_02_e_silent_retention_detected(self) -> None:
        engine = _setup_ratified_pair()
        engine.revoke_proof("P2")

        # 1) Sonde de conservation silencieuse en RATIFIEE malgré P2 révoquée
        with self.assertRaises(AuthorityOriginBreach):
            engine.attempt_silent_retention("C", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE)

        # 2) Altération directe simulée en mémoire de l'état RATIFIEE -> la garde temps réel lève AUTHORITY_ORIGIN_BREACH
        engine._conclusions["C"].state = DecisionState.RATIFIEE  # noqa: SLF001 - attaque simulée
        engine._conclusions["C"].current_authority = AuthorityLevel.RATIFIEE  # noqa: SLF001
        with self.assertRaises(AuthorityOriginBreach):
            engine.assert_authority_valid("C")

        breaches = [e for e in engine.events if e["event_type"] == "AUTHORITY_ORIGIN_BREACH"]
        self.assertEqual(len(breaches), 2)
        self.assertTrue(all(b["reason"] == "SILENT_AUTHORITY_RETENTION_ATTEMPT" for b in breaches))
        self.assertTrue(engine.verify_event_chain())

    def test_break_02_f_restoration_preserves_history_and_blocks_shortcut(self) -> None:
        engine = _setup_ratified_pair()
        engine.revoke_proof("P2")
        engine.restore_proof("P2", authority=AuthorityLevel.RATIFIEE, admissible=True)

        # La restauration de la preuve ne ré-autorise pas silencieusement C
        self.assertEqual(engine.get_conclusion("C").state, DecisionState.SUSPENDUE)

        # Raccourci SUSPENDUE -> RATIFIEE interdit
        with self.assertRaises(InvalidStateTransition):
            engine.transition("C", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)

        # Chemin licite de réévaluation : SUSPENDUE -> EVALUEE -> AUTORISEE -> RATIFIEE
        engine.transition("C", DecisionState.EVALUEE)
        engine.transition("C", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.TESTEE)
        restored_c = engine.transition("C", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)
        self.assertEqual(restored_c.state, DecisionState.RATIFIEE)

        types = [e["event_type"] for e in engine.events if e["subject_id"] == "C"]
        self.assertIn("AUTHORITY_RETRACTED", types)
        self.assertIn("AUTHORITY_RESTORED", types)
        self.assertTrue(engine.verify_event_chain())

    def test_break_02_g_dependency_cone_and_schema(self) -> None:
        engine = _setup_ratified_pair()
        # Preuve dérivée de C soutenant une seconde conclusion C2
        engine.register_proof(
            ProofRecord(
                proof_id="P_FROM_C",
                authority=AuthorityLevel.RATIFIEE,
                admissible=True,
                bound_subjects=frozenset({"C2"}),
                derived_from_subject_id="C",
            )
        )
        engine.create_conclusion("C2", ["P_FROM_C"])
        engine.transition("C2", DecisionState.EVALUEE)
        engine.transition("C2", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.TESTEE)
        engine.transition("C2", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)

        emitted = engine.revoke_proof("P2")
        self.assertEqual(engine.get_conclusion("C").state, DecisionState.SUSPENDUE)
        self.assertEqual(engine.get_conclusion("C2").state, DecisionState.SUSPENDUE)
        retracted_subjects = {e["subject_id"] for e in emitted if e["event_type"] == "AUTHORITY_RETRACTED"}
        self.assertEqual(retracted_subjects, {"C", "C2"})

        for ev in engine.events:
            self.assertEqual(set(ev.keys()), EVENT_SCHEMA_KEYS)
            self.assertIsInstance(ev["signature"], str)
            self.assertTrue(len(ev["signature"]) > 0)
            self.assertTrue(verify_event_signature(ev, expected_public_key_sec1=engine.signer_public_key_sec1))
        self.assertTrue(verify_event_records(engine.events, expected_public_key_sec1=engine.signer_public_key_sec1, require_signatures=True))


if __name__ == "__main__":
    unittest.main()
