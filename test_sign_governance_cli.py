"""Tests unitaires de sign_governance_cli.py dans des répertoires temporaires isolés."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import tempfile
import unittest

import sign_governance_cli

BASE_DIR = Path(__file__).resolve().parent


class TestSignGovernanceCLI(unittest.TestCase):
    """Vérifie la CLI humaine sans jamais modifier les fichiers réels de supela_aims_audit."""

    def test_refuses_storing_private_keys_inside_repo_by_default(self) -> None:
        in_repo = BASE_DIR / "forbidden_keys_subdir"
        rc = sign_governance_cli.main(["init-human-pki", "--out-dir", str(in_repo)])
        self.assertEqual(rc, 1)
        self.assertFalse(in_repo.exists())

    def test_init_sign_verify_tamper_and_competence_in_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            keys_dir = tmp / "human_keys"
            rc_init = sign_governance_cli.main(
                ["init-human-pki", "--out-dir", str(keys_dir), "--approver", "Jean-François Gadbois"]
            )
            self.assertEqual(rc_init, 0)
            priv_bundle = keys_dir / "human_pki_private.json"
            pub_chain = keys_dir / "human_pki_public_chain.json"
            self.assertTrue(priv_bundle.is_file())
            self.assertTrue(pub_chain.is_file())

            # Copie temporaire du registre d'approbation réinitialisée en état non signé pour le test
            tmp_approval = tmp / "GOVERNANCE_APPROVAL_RECORD.json"
            shutil.copy2(BASE_DIR / "GOVERNANCE_APPROVAL_RECORD.json", tmp_approval)
            unsigned_data = json.loads(tmp_approval.read_text(encoding="utf-8"))
            unsigned_data["status"] = "AWAITING_HUMAN_SIGNATURE"
            unsigned_data["human_cert_id"] = None
            unsigned_data["human_signature_b64"] = None
            unsigned_data["signed_at_utc"] = None
            tmp_approval.write_text(json.dumps(unsigned_data, ensure_ascii=False, indent=2), encoding="utf-8")

            # 1) Non signé -> verify-approval doit échouer (exit 1)
            rc_unsigned = sign_governance_cli.main(
                ["verify-approval", "--public-chain", str(pub_chain), "--approval-file", str(tmp_approval)]
            )
            self.assertEqual(rc_unsigned, 1)

            # 2) Signature humaine sur copie temporaire -> exit 0
            rc_sign = sign_governance_cli.main(
                [
                    "sign-approval",
                    "--key-bundle",
                    str(priv_bundle),
                    "--approval-file",
                    str(tmp_approval),
                    "--review-ref",
                    "PV-DIR-2026-12-01",
                    "--confirm-human-review",
                ]
            )
            self.assertEqual(rc_sign, 0)

            # 3) Vérification après signature -> exit 0
            rc_ver = sign_governance_cli.main(
                ["verify-approval", "--public-chain", str(pub_chain), "--approval-file", str(tmp_approval)]
            )
            self.assertEqual(rc_ver, 0)

            # 4) Altération post-signature -> exit 1
            tampered = json.loads(tmp_approval.read_text(encoding="utf-8"))
            tampered["human_approver"] = "Attaquant"
            tmp_approval.write_text(json.dumps(tampered, ensure_ascii=False, indent=2), encoding="utf-8")
            rc_tamper = sign_governance_cli.main(
                ["verify-approval", "--public-chain", str(pub_chain), "--approval-file", str(tmp_approval)]
            )
            self.assertEqual(rc_tamper, 1)

            # 5) Ajout d'un justificatif de compétence sur copie temporaire
            tmp_comp = tmp / "COMPETENCE_REGISTER.json"
            shutil.copy2(BASE_DIR / "COMPETENCE_REGISTER.json", tmp_comp)
            rc_comp = sign_governance_cli.main(
                [
                    "add-competence",
                    "--register-file",
                    str(tmp_comp),
                    "--role",
                    "independent_auditor",
                    "--person",
                    "Auditeur Externe Test",
                    "--credential",
                    "ISO/IEC 42001 Lead Auditor",
                    "--evidence-ref",
                    "CERT-42001-0001",
                ]
            )
            self.assertEqual(rc_comp, 0)
            comp_data = json.loads(tmp_comp.read_text(encoding="utf-8"))
            self.assertEqual(comp_data["status"], "HUMAN_EVIDENCE_RECORDED")
            self.assertEqual(len(comp_data["evidence_records"]), 1)


if __name__ == "__main__":
    unittest.main()
