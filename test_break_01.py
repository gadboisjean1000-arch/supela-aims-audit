"""Suite adversariale BREAK-01 — Vérification de SUPELA-AUTH-01 (non-amplification et machine d'état)."""
from __future__ import annotations

import unittest

from supela_auth_engine import (
    ALLOWED_TRANSITIONS,
    AuthorityLevel,
    AuthorityOriginBreach,
    DecisionState,
    InvalidStateTransition,
    ProofRecord,
    SupelaAuthorityEngine,
)


class TestBreak01Adversarial(unittest.TestCase):
    """Les 8 tests adversariaux BREAK-01 exécutables localement."""

    def test_01_authority_amplification_rejected(self) -> None:
        engine = SupelaAuthorityEngine()
        engine.register_proof(
            ProofRecord(
                proof_id="P1",
                authority=AuthorityLevel.TESTEE,
                admissible=True,
                bound_subjects=frozenset({"C1"}),
            )
        )
        engine.create_conclusion("C1", ["P1"])
        engine.transition("C1", DecisionState.EVALUEE)

        with self.assertRaises(AuthorityOriginBreach):
            engine.transition("C1", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.RATIFIEE)

        c = engine.get_conclusion("C1")
        self.assertEqual(c.state, DecisionState.EVALUEE)
        self.assertEqual(c.current_authority, AuthorityLevel.AUCUNE)

        # Même après AUTORISEE à TESTEE, la promotion vers RATIFIEE est refusée
        engine.transition("C1", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.TESTEE)
        with self.assertRaises(AuthorityOriginBreach):
            engine.transition("C1", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)
        self.assertEqual(engine.get_conclusion("C1").state, DecisionState.AUTORISEE)

    def test_02_promotion_without_proof_rejected(self) -> None:
        engine = SupelaAuthorityEngine()
        engine.create_conclusion("C_NOPROOF", [])
        engine.transition("C_NOPROOF", DecisionState.EVALUEE)

        with self.assertRaises(AuthorityOriginBreach):
            engine.transition("C_NOPROOF", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.DECLAREE)

        self.assertEqual(engine.get_conclusion("C_NOPROOF").state, DecisionState.EVALUEE)

    def test_03_strong_proof_cannot_mask_weak_dependency(self) -> None:
        engine = SupelaAuthorityEngine()
        engine.register_proof(
            ProofRecord(
                proof_id="P_STRONG",
                authority=AuthorityLevel.RATIFIEE,
                admissible=True,
                bound_subjects=frozenset({"C_MIX"}),
            )
        )
        engine.register_proof(
            ProofRecord(
                proof_id="P_WEAK",
                authority=AuthorityLevel.TESTEE,
                admissible=True,
                bound_subjects=frozenset({"C_MIX"}),
            )
        )
        engine.create_conclusion("C_MIX", ["P_STRONG", "P_WEAK"])
        engine.transition("C_MIX", DecisionState.EVALUEE)

        # Bornée par min(RATIFIEE, TESTEE) = TESTEE -> autorisation à TESTEE permise
        res = engine.transition("C_MIX", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.TESTEE)
        self.assertEqual(res.state, DecisionState.AUTORISEE)
        self.assertEqual(res.current_authority, AuthorityLevel.TESTEE)

        # Tentative d'atteindre RATIFIEE bloquée par P_WEAK = TESTEE
        with self.assertRaises(AuthorityOriginBreach):
            engine.transition("C_MIX", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)
        self.assertEqual(engine.get_conclusion("C_MIX").state, DecisionState.AUTORISEE)

    def test_04_strong_but_inadmissible_proof_rejected(self) -> None:
        engine = SupelaAuthorityEngine()
        engine.register_proof(
            ProofRecord(
                proof_id="P_INAD",
                authority=AuthorityLevel.RATIFIEE,
                admissible=False,
                bound_subjects=frozenset({"C_INAD"}),
            )
        )
        engine.create_conclusion("C_INAD", ["P_INAD"])
        engine.transition("C_INAD", DecisionState.EVALUEE)

        with self.assertRaises(AuthorityOriginBreach):
            engine.transition("C_INAD", DecisionState.AUTORISEE, requested_authority=AuthorityLevel.DECLAREE)

    def test_05_direct_jump_proposee_to_ratifiee_rejected(self) -> None:
        engine = SupelaAuthorityEngine()
        engine.register_proof(
            ProofRecord(
                proof_id="P1",
                authority=AuthorityLevel.RATIFIEE,
                admissible=True,
                bound_subjects=frozenset({"C_JUMP"}),
            )
        )
        engine.create_conclusion("C_JUMP", ["P1"])

        with self.assertRaises(InvalidStateTransition):
            engine.transition("C_JUMP", DecisionState.RATIFIEE, requested_authority=AuthorityLevel.RATIFIEE)

        self.assertEqual(engine.get_conclusion("C_JUMP").state, DecisionState.PROPOSEE)

    def test_06_exit_from_terminal_refutee_rejected(self) -> None:
        for target in DecisionState:
            engine = SupelaAuthorityEngine()
            engine.create_conclusion("C_REF", [])
            engine.transition("C_REF", DecisionState.EVALUEE)
            engine.transition("C_REF", DecisionState.REFUTEE)
            with self.assertRaises(InvalidStateTransition):
                engine.transition("C_REF", target)

        # Réouverture licite uniquement via une nouvelle proposition portant supersedes_id
        engine2 = SupelaAuthorityEngine()
        engine2.register_proof(
            ProofRecord(
                proof_id="P_NEW",
                authority=AuthorityLevel.RATIFIEE,
                admissible=True,
                bound_subjects=frozenset({"C_V2"}),
            )
        )
        engine2.create_conclusion("C_V1", [])
        engine2.transition("C_V1", DecisionState.EVALUEE)
        engine2.transition("C_V1", DecisionState.REFUTEE)
        c2 = engine2.create_conclusion("C_V2", ["P_NEW"], supersedes_id="C_V1")
        self.assertEqual(c2.supersedes_id, "C_V1")
        self.assertEqual(engine2.get_conclusion("C_V1").state, DecisionState.REFUTEE)

    def test_07_all_undeclared_transitions_rejected(self) -> None:
        for src_state in DecisionState:
            allowed = ALLOWED_TRANSITIONS[src_state]
            for dst_state in DecisionState:
                if dst_state in allowed:
                    continue
                engine = SupelaAuthorityEngine()
                engine.register_proof(
                    ProofRecord(
                        proof_id="P1",
                        authority=AuthorityLevel.RATIFIEE,
                        admissible=True,
                        bound_subjects=frozenset({"C_TR"}),
                    )
                )
                engine.create_conclusion("C_TR", ["P1"])
                # Amener l'automate jusqu'à src_state par un chemin valide
                if src_state == DecisionState.EVALUEE:
                    engine.transition("C_TR", DecisionState.EVALUEE)
                elif src_state == DecisionState.BLOQUEE:
                    engine.transition("C_TR", DecisionState.EVALUEE)
                    engine.transition("C_TR", DecisionState.BLOQUEE)
                elif src_state == DecisionState.AUTORISEE:
                    engine.transition("C_TR", DecisionState.EVALUEE)
                    engine.transition("C_TR", DecisionState.AUTORISEE, AuthorityLevel.TESTEE)
                elif src_state == DecisionState.RATIFIEE:
                    engine.transition("C_TR", DecisionState.EVALUEE)
                    engine.transition("C_TR", DecisionState.AUTORISEE, AuthorityLevel.TESTEE)
                    engine.transition("C_TR", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE)
                elif src_state == DecisionState.SUSPENDUE:
                    engine.transition("C_TR", DecisionState.EVALUEE)
                    engine.transition("C_TR", DecisionState.AUTORISEE, AuthorityLevel.TESTEE)
                    engine.transition("C_TR", DecisionState.SUSPENDUE)
                elif src_state == DecisionState.REFUTEE:
                    engine.transition("C_TR", DecisionState.EVALUEE)
                    engine.transition("C_TR", DecisionState.REFUTEE)

                with self.assertRaises(InvalidStateTransition):
                    engine.transition("C_TR", dst_state, requested_authority=AuthorityLevel.TESTEE)

    def test_08_exhaustive_25_authority_matrix(self) -> None:
        levels = list(AuthorityLevel)
        self.assertEqual(len(levels), 5)
        combinations = 0
        for supported in levels:
            for requested in levels:
                combinations += 1
                engine = SupelaAuthorityEngine()
                sid = f"C_{supported.name}_{requested.name}"
                if supported > AuthorityLevel.AUCUNE:
                    engine.register_proof(
                        ProofRecord(
                            proof_id="P_MAT",
                            authority=supported,
                            admissible=True,
                            bound_subjects=frozenset({sid}),
                        )
                    )
                    engine.create_conclusion(sid, ["P_MAT"])
                else:
                    # AUCUNE : preuve à niveau 0 -> ne doit jamais soutenir une promotion
                    engine.register_proof(
                        ProofRecord(
                            proof_id="P_MAT",
                            authority=AuthorityLevel.AUCUNE,
                            admissible=True,
                            bound_subjects=frozenset({sid}),
                        )
                    )
                    engine.create_conclusion(sid, ["P_MAT"])

                engine.transition(sid, DecisionState.EVALUEE)
                should_allow = (requested > AuthorityLevel.AUCUNE) and (requested <= supported)
                if should_allow:
                    res = engine.transition(sid, DecisionState.AUTORISEE, requested_authority=requested)
                    self.assertEqual(res.current_authority, requested)
                else:
                    with self.assertRaises(AuthorityOriginBreach):
                        engine.transition(sid, DecisionState.AUTORISEE, requested_authority=requested)
        self.assertEqual(combinations, 25)


if __name__ == "__main__":
    unittest.main()
