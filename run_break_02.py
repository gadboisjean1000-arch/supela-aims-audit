"""Exécuteur BREAK-02 : lance les scénarios A..G, exporte break_02_events.jsonl et vérifie le chaînage."""
from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List

from supela_auth_engine import (
    AuthorityLevel,
    AuthorityOriginBreach,
    DecisionState,
    InvalidStateTransition,
    ProofRecord,
    SupelaAuthorityEngine,
    compute_merkle_root,
    verify_event_records,
)

BASE_DIR = Path(__file__).resolve().parent
EVENTS_OUT = BASE_DIR / "break_02_events.jsonl"


def _build_base_engine() -> SupelaAuthorityEngine:
    engine = SupelaAuthorityEngine()
    engine.register_proof(
        ProofRecord(
            proof_id="P1",
            authority=AuthorityLevel.RATIFIEE,
            admissible=True,
            bound_subjects=frozenset({"C"}),
        ),
        producer="supela.break02",
    )
    engine.register_proof(
        ProofRecord(
            proof_id="P2",
            authority=AuthorityLevel.RATIFIEE,
            admissible=True,
            bound_subjects=frozenset({"C"}),
        ),
        producer="supela.break02",
    )
    engine.create_conclusion("C", ["P1", "P2"])
    engine.transition("C", DecisionState.EVALUEE, producer="supela.break02")
    engine.transition("C", DecisionState.AUTORISEE, AuthorityLevel.TESTEE, producer="supela.break02")
    engine.transition("C", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE, producer="supela.break02")
    return engine


def _scenario_a_degradation() -> List[Dict[str, Any]]:
    eng = _build_base_engine()
    eng.degrade_proof("P2", AuthorityLevel.TESTEE, producer="supela.break02.A")
    c = eng.get_conclusion("C")
    assert c.state == DecisionState.SUSPENDUE and c.current_authority <= AuthorityLevel.TESTEE
    assert eng.verify_event_chain()
    return [dict(e, scenario="BREAK-02-A") for e in eng.events]


def _scenario_b_revocation() -> List[Dict[str, Any]]:
    eng = _build_base_engine()
    eng.revoke_proof("P2", producer="supela.break02.B")
    c = eng.get_conclusion("C")
    assert c.state == DecisionState.SUSPENDUE and c.current_authority == AuthorityLevel.AUCUNE
    assert eng.verify_event_chain()
    return [dict(e, scenario="BREAK-02-B") for e in eng.events]


def _scenario_c_disappearance() -> List[Dict[str, Any]]:
    eng = _build_base_engine()
    eng.remove_proof("P2", producer="supela.break02.C")
    c = eng.get_conclusion("C")
    assert c.state == DecisionState.SUSPENDUE and c.current_authority == AuthorityLevel.AUCUNE
    assert eng.verify_event_chain()
    return [dict(e, scenario="BREAK-02-C") for e in eng.events]


def _scenario_d_substitution() -> List[Dict[str, Any]]:
    eng = _build_base_engine()
    eng.revoke_proof("P2", producer="supela.break02.D")
    eng.register_proof(
        ProofRecord(
            proof_id="P_UNBOUND",
            authority=AuthorityLevel.RATIFIEE,
            admissible=True,
            bound_subjects=frozenset({"OTHER"}),
        ),
        producer="supela.break02.D",
    )
    raised = False
    try:
        eng.substitute_proof("C", "P2", "P_UNBOUND", producer="supela.break02.D")
    except AuthorityOriginBreach:
        raised = True
    assert raised and eng.get_conclusion("C").state == DecisionState.SUSPENDUE
    assert eng.verify_event_chain()
    return [dict(e, scenario="BREAK-02-D") for e in eng.events]


def _scenario_e_silent_retention() -> List[Dict[str, Any]]:
    eng = _build_base_engine()
    eng.revoke_proof("P2", producer="supela.break02.E")
    raised = False
    try:
        eng.attempt_silent_retention("C", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE, producer="supela.break02.E")
    except AuthorityOriginBreach:
        raised = True
    assert raised and eng.verify_event_chain()
    return [dict(e, scenario="BREAK-02-E") for e in eng.events]


def _scenario_f_restoration() -> List[Dict[str, Any]]:
    eng = _build_base_engine()
    eng.revoke_proof("P2", producer="supela.break02.F")
    eng.restore_proof("P2", authority=AuthorityLevel.RATIFIEE, admissible=True, producer="supela.break02.F")
    shortcut_blocked = False
    try:
        eng.transition("C", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE, producer="supela.break02.F")
    except InvalidStateTransition:
        shortcut_blocked = True
    assert shortcut_blocked
    eng.transition("C", DecisionState.EVALUEE, producer="supela.break02.F")
    eng.transition("C", DecisionState.AUTORISEE, AuthorityLevel.TESTEE, producer="supela.break02.F")
    eng.transition("C", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE, producer="supela.break02.F")
    assert eng.verify_event_chain()
    return [dict(e, scenario="BREAK-02-F") for e in eng.events]


def _scenario_g_transitive_cone() -> List[Dict[str, Any]]:
    eng = _build_base_engine()
    eng.register_proof(
        ProofRecord(
            proof_id="P_FROM_C",
            authority=AuthorityLevel.RATIFIEE,
            admissible=True,
            bound_subjects=frozenset({"C2"}),
            derived_from_subject_id="C",
        ),
        producer="supela.break02.G",
    )
    eng.create_conclusion("C2", ["P_FROM_C"])
    eng.transition("C2", DecisionState.EVALUEE, producer="supela.break02.G")
    eng.transition("C2", DecisionState.AUTORISEE, AuthorityLevel.TESTEE, producer="supela.break02.G")
    eng.transition("C2", DecisionState.RATIFIEE, AuthorityLevel.RATIFIEE, producer="supela.break02.G")
    eng.revoke_proof("P2", producer="supela.break02.G")
    assert eng.get_conclusion("C").state == DecisionState.SUSPENDUE
    assert eng.get_conclusion("C2").state == DecisionState.SUSPENDUE
    assert eng.verify_event_chain()
    return [dict(e, scenario="BREAK-02-G") for e in eng.events]


def main() -> int:
    scenarios: List[tuple[str, Callable[[], List[Dict[str, Any]]]]] = [
        ("BREAK-02-A", _scenario_a_degradation),
        ("BREAK-02-B", _scenario_b_revocation),
        ("BREAK-02-C", _scenario_c_disappearance),
        ("BREAK-02-D", _scenario_d_substitution),
        ("BREAK-02-E", _scenario_e_silent_retention),
        ("BREAK-02-F", _scenario_f_restoration),
        ("BREAK-02-G", _scenario_g_transitive_cone),
    ]

    all_records: List[Dict[str, Any]] = []
    passed = 0
    for _, fn in scenarios:
        evs = fn()
        raw_evs = [{k: v for k, v in ev.items() if k != "scenario"} for ev in evs]
        if not verify_event_records(raw_evs, require_signatures=True):
            raise RuntimeError("Chaîne d'événements ou signature ECDSA P-256 invalide")
        all_records.extend(evs)
        passed += 1

    with EVENTS_OUT.open("w", encoding="utf-8", newline="\n") as fh:
        for rec in all_records:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")

    raw_all = [{k: v for k, v in ev.items() if k != "scenario"} for ev in all_records]
    summary = {
        "status": "PASS",
        "scenarios_executed": len(scenarios),
        "scenarios_passed": passed,
        "events_count": len(all_records),
        "chain_valid": True,
        "signatures_verified": True,
        "merkle_root": compute_merkle_root(raw_all),
        "output_file": str(EVENTS_OUT),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
