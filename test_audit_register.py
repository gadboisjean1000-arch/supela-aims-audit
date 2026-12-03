"""Validation du registre d'audit audit_register.jsonl, de AIMS_SCOPE.md et du journal break_02_events.jsonl."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from supela_auth_engine import EVENT_SCHEMA_KEYS, verify_event_records
import seal_aims_manifest

BASE_DIR = Path(__file__).resolve().parent
REGISTER_PATH = BASE_DIR / "audit_register.jsonl"
SCOPE_PATH = BASE_DIR / "AIMS_SCOPE.md"
CONTEXT_PATH = BASE_DIR / "AIMS_CONTEXT.md"
PARTIES_PATH = BASE_DIR / "INTERESTED_PARTIES.json"
MATRIX_PATH = BASE_DIR / "AUTHORITY_MATRIX.json"
MANIFEST_PATH = BASE_DIR / "MANIFEST_AIMS.sha256.json"
EVENTS_PATH = BASE_DIR / "break_02_events.jsonl"
RISK_METHOD_PATH = BASE_DIR / "AI_RISK_METHOD.md"
SOA_PATH = BASE_DIR / "SoA.json"
RISK_TREATMENT_PATH = BASE_DIR / "RISK_TREATMENT.json"
AIA_TEMPLATE_PATH = BASE_DIR / "AI_IMPACT_ASSESSMENTS" / "AIA_TEMPLATE.md"
AIA_001_PATH = BASE_DIR / "AI_IMPACT_ASSESSMENTS" / "AIA-001-SUPELA-GATEWAY.md"
BENCHMARK_PATH = BASE_DIR / "sidecar_benchmark_report.json"

ALLOWED_REGISTER_STATUSES = frozenset(
    {"OPEN", "PARTIAL", "EVIDENCED", "NONCONFORMITY", "NOT_APPLICABLE", "CLOSED"}
)
REQUIRED_REGISTER_KEYS = frozenset(
    {
        "audit_id",
        "clause",
        "title",
        "supela_control",
        "required_evidence",
        "observed_evidence",
        "status",
        "gap",
        "action_priority",
        "updated_at",
        "normative_disclaimer",
    }
)
EXPECTED_CORE_IDS = frozenset(
    {
        "AUD-4.1",
        "AUD-4.2",
        "AUD-4.3",
        "AUD-4.4",
        "AUD-5.1",
        "AUD-5.2",
        "AUD-5.3",
        "AUD-6.1.1",
        "AUD-6.1.2",
        "AUD-6.1.3",
        "AUD-6.1.4",
        "AUD-6.2",
        "AUD-6.3",
        "AUD-7.1",
        "AUD-7.2",
        "AUD-7.3",
        "AUD-7.4",
        "AUD-7.5",
        "AUD-8.1",
        "AUD-8.2",
        "AUD-8.3",
        "AUD-8.4",
        "AUD-9.1",
        "AUD-9.2",
        "AUD-9.3",
        "AUD-10.1",
        "AUD-10.2",
    }
)


class TestAuditRegisterAndArtifacts(unittest.TestCase):
    """Vérifie la validité structurelle et l'honnêteté épistémique du paquet d'audit."""

    def test_aims_scope_exists_and_non_empty(self) -> None:
        self.assertTrue(SCOPE_PATH.is_file(), "AIMS_SCOPE.md doit exister")
        text = SCOPE_PATH.read_text(encoding="utf-8")
        self.assertIn("4.3", text)
        self.assertIn("IN-SCOPE", text)
        self.assertIn("OUT-OF-SCOPE", text)
        self.assertIn("NON RATIFIÉ", text)

    def test_audit_register_jsonl_valid_and_no_compliant_claim(self) -> None:
        self.assertTrue(REGISTER_PATH.is_file(), "audit_register.jsonl doit exister")
        lines = [ln for ln in REGISTER_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), len(EXPECTED_CORE_IDS))

        seen_ids: set[str] = set()
        for ln in lines:
            obj = json.loads(ln)
            self.assertIsInstance(obj, dict)
            self.assertEqual(set(obj.keys()), REQUIRED_REGISTER_KEYS)
            self.assertNotIn(obj["audit_id"], seen_ids)
            seen_ids.add(obj["audit_id"])
            self.assertNotEqual(obj["status"], "COMPLIANT")
            self.assertIn(obj["status"], ALLOWED_REGISTER_STATUSES)
            self.assertTrue(obj["normative_disclaimer"])

        self.assertEqual(seen_ids, EXPECTED_CORE_IDS)

    def test_break_02_events_jsonl_valid_and_chained_per_scenario(self) -> None:
        self.assertTrue(EVENTS_PATH.is_file(), "break_02_events.jsonl doit exister")
        lines = [ln for ln in EVENTS_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreater(len(lines), 0)

        by_scenario: dict[str, list[dict]] = {}
        for ln in lines:
            obj = json.loads(ln)
            scenario = obj.pop("scenario", "UNKNOWN")
            self.assertEqual(set(obj.keys()), EVENT_SCHEMA_KEYS)
            by_scenario.setdefault(scenario, []).append(obj)

        self.assertGreaterEqual(len(by_scenario), 7)
        for scenario, records in by_scenario.items():
            self.assertTrue(
                verify_event_records(records, require_signatures=True),
                f"Chaînage AUTH-02 ou signature ECDSA P-256 invalide pour {scenario}",
            )

    def test_aims_context_p0_exists_and_unratified(self) -> None:
        self.assertTrue(CONTEXT_PATH.is_file(), "AIMS_CONTEXT.md doit exister")
        text = CONTEXT_PATH.read_text(encoding="utf-8")
        self.assertIn("4.1", text)
        self.assertIn("Enjeux internes", text)
        self.assertIn("Enjeux externes", text)
        self.assertIn("NON RATIFIÉ", text)

    def test_interested_parties_p0_valid(self) -> None:
        self.assertTrue(PARTIES_PATH.is_file(), "INTERESTED_PARTIES.json doit exister")
        data = json.loads(PARTIES_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data["clause"], "4.2")
        self.assertEqual(data["status"], "DRAFT_CANDIDATE_UNRATIFIED")
        self.assertGreaterEqual(len(data["parties"]), 4)

    def test_authority_matrix_p0_valid_and_ai_restricted(self) -> None:
        self.assertTrue(MATRIX_PATH.is_file(), "AUTHORITY_MATRIX.json doit exister")
        data = json.loads(MATRIX_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data["clause"], "5.3")
        self.assertEqual(data["status"], "DRAFT_CANDIDATE_UNRATIFIED")
        roles = {r["role_id"]: r for r in data["roles"]}
        self.assertIn("ai_system_agent", roles)
        self.assertFalse(roles["ai_system_agent"]["can_ratify"])
        self.assertFalse(roles["ai_system_agent"]["can_approve_aims_scope"])
        for role in roles.values():
            self.assertFalse(role["can_modify_history"])

    def test_manifest_aims_exists_and_verifies(self) -> None:
        self.assertTrue(MANIFEST_PATH.is_file(), "MANIFEST_AIMS.sha256.json doit exister")
        self.assertEqual(seal_aims_manifest.verify(), 0)

    def test_perishable_runs_are_unsealed_and_sealed_files_are_lf(self) -> None:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        files = manifest["files"]
        self.assertNotIn("sidecar_benchmark_report.json", files)
        self.assertNotIn("break_02_events.jsonl", files)
        self.assertEqual(manifest["version"], "0.6.2-draft")
        for rel in files:
            blob = (BASE_DIR / rel).read_bytes()
            self.assertNotIn(b"\r", blob, rel)

    def test_p1_risk_soa_and_aia_deliverables_valid(self) -> None:
        self.assertTrue(RISK_METHOD_PATH.is_file())
        self.assertIn("6.1.2", RISK_METHOD_PATH.read_text(encoding="utf-8"))

        soa = json.loads(SOA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(soa["clause"], "6.1.3")
        self.assertEqual(soa["status"], "DRAFT_CANDIDATE_UNRATIFIED")
        self.assertGreaterEqual(len(soa["controls"]), 15)
        for ctrl in soa["controls"]:
            self.assertNotIn("pharmaceutique", ctrl["justification"].lower())
            self.assertNotEqual(ctrl["implementation_status"], "CERTIFIED")

        rt = json.loads(RISK_TREATMENT_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rt["status"], "DRAFT_CANDIDATE_UNRATIFIED")
        self.assertGreaterEqual(len(rt["risks"]), 5)

        self.assertTrue(AIA_TEMPLATE_PATH.is_file())
        self.assertTrue(AIA_001_PATH.is_file())
        self.assertIn("NON RATIFIÉ", AIA_001_PATH.read_text(encoding="utf-8"))

    def test_sidecar_benchmark_report_valid(self) -> None:
        self.assertTrue(BENCHMARK_PATH.is_file(), "sidecar_benchmark_report.json doit exister")
        rep = json.loads(BENCHMARK_PATH.read_text(encoding="utf-8"))
        self.assertEqual(rep["status"], "PASS")
        self.assertEqual(rep["unexpected_errors"], 0)
        self.assertTrue(rep["chain_valid"])
        self.assertTrue(rep["signatures_valid"])
        self.assertFalse(rep["split_brain_detected"])
        self.assertGreaterEqual(rep["total_requests"], 100)

    def test_complete_aims_corpus_and_open_human_gates_honest(self) -> None:
        required_files = [
            "AIMS_PROCESS_MAP.json",
            "AI_POLICY.md",
            "AI_RISK_REGISTER.jsonl",
            "AI_OBJECTIVES.json",
            "AIMS_RESOURCES.json",
            "COMPETENCE_REGISTER.json",
            "AWARENESS_LOG.jsonl",
            "COMMUNICATION_PLAN.md",
            "INTERNAL_AUDIT_PROGRAM.md",
            "GOVERNANCE_APPROVAL_RECORD.json",
            "CORRECTIVE_ACTION_LOG.jsonl",
            "README.md",
            "AUDIT_MANDATE_RFP_9_2.md",
            "sign_governance_cli.py",
            "audit_integrity_gate.py",
            "ISO19011_AUDIT_CHECKLIST.md",
            "test_break_05_network_integrity.py",
        ]
        for fname in required_files:
            self.assertTrue((BASE_DIR / fname).is_file(), f"Fichier manquant : {fname}")

        approval = json.loads((BASE_DIR / "GOVERNANCE_APPROVAL_RECORD.json").read_text(encoding="utf-8"))
        self.assertEqual(approval["status"], "HUMAN_SIGNED")
        self.assertIsInstance(approval["human_signature_b64"], str)
        self.assertTrue(len(approval["human_signature_b64"].strip()) > 0)
        self.assertIsInstance(approval["signed_at_utc"], str)
        self.assertTrue(len(approval["signed_at_utc"].strip()) > 0)

        comp = json.loads((BASE_DIR / "COMPETENCE_REGISTER.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["status"], "AWAITING_HUMAN_EVIDENCE")
        self.assertEqual(comp["evidence_records"], [])

        awr_lines = [ln for ln in (BASE_DIR / "AWARENESS_LOG.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(awr_lines), 1)
        self.assertEqual(json.loads(awr_lines[0])["human_attestations_count"], 0)

        risk_lines = [ln for ln in (BASE_DIR / "AI_RISK_REGISTER.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(risk_lines), 8)
        for ln in risk_lines:
            json.loads(ln)

        corr_lines = [ln for ln in (BASE_DIR / "CORRECTIVE_ACTION_LOG.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(corr_lines), 3)
        for ln in corr_lines:
            self.assertTrue(json.loads(ln)["verified_by_retest"])

        # Vérifie que AUD-7.2 et AUD-9.2 restent strictement OPEN, AUD-5.1/9.3 sont PARTIAL (et 0 CLOSED/COMPLIANT)
        reg_by_id = {
            json.loads(ln)["audit_id"]: json.loads(ln)
            for ln in REGISTER_PATH.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        }
        for partial_id in ("AUD-5.1", "AUD-9.3"):
            self.assertEqual(reg_by_id[partial_id]["status"], "PARTIAL", f"{partial_id} doit être PARTIAL après signature")
        for open_id in ("AUD-7.2", "AUD-9.2"):
            self.assertEqual(reg_by_id[open_id]["status"], "OPEN", f"{open_id} doit rester OPEN")
        for row in reg_by_id.values():
            self.assertNotIn(row["status"], ("CLOSED", "COMPLIANT"))


if __name__ == "__main__":
    unittest.main()
