"""Suite adversariale BREAK-04 — PKI 3 niveaux, CRL anti-rollback, preuves signées bout-en-bout et sidecar."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

from supela_auth_engine import DecisionState
from supela_p256 import generate_p256_keypair
from supela_pki import (
    PKIValidationError,
    PKIVerifier,
    SignedProofEnvelope,
    issue_certificate,
    issue_crl,
    sign_governance_approval,
    sign_proof_envelope,
)
from supela_sidecar import SupelaSidecarServer

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _http_json(url: str, payload: Dict[str, Any] | None = None, method: str = "POST") -> Tuple[int, Dict[str, Any]]:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _DIRECT_OPENER.open(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        with err:
            return err.code, json.loads(err.read().decode("utf-8"))


def _build_pki_fixture(now_ts: float = 1_764_600_000.0) -> Dict[str, Any]:
    root_kp = generate_p256_keypair()
    runtime_kp = generate_p256_keypair()
    ephem_kp = generate_p256_keypair()

    root_cert = issue_certificate(
        issuer_keypair=root_kp,
        issuer_cert_id="ROOT-CA-01",
        cert_id="ROOT-CA-01",
        tier="ROOT",
        subject_id="supela.root.ca",
        subject_role="root_ca",
        subject_keypair=root_kp,
        not_before_ts=now_ts - 3600,
        not_after_ts=now_ts + 86400 * 365,
        allowed_scopes=("ca:issue", "crl:sign"),
    )
    runtime_cert = issue_certificate(
        issuer_keypair=root_kp,
        issuer_cert_id="ROOT-CA-01",
        cert_id="RUNTIME-CA-01",
        tier="RUNTIME",
        subject_id="supela.runtime.ca",
        subject_role="runtime_ca",
        subject_keypair=runtime_kp,
        not_before_ts=now_ts - 3600,
        not_after_ts=now_ts + 86400 * 30,
        allowed_scopes=("ca:issue", "proof:sign", "human:ratify"),
    )
    ephem_cert = issue_certificate(
        issuer_keypair=runtime_kp,
        issuer_cert_id="RUNTIME-CA-01",
        cert_id="EPHEM-OP-01",
        tier="EPHEMERAL",
        subject_id="operator.local.1",
        subject_role="human_authority_direction",
        subject_keypair=ephem_kp,
        not_before_ts=now_ts - 600,
        not_after_ts=now_ts + 3600,
        allowed_scopes=("proof:sign", "human:ratify"),
    )
    return {
        "now": now_ts,
        "root_kp": root_kp,
        "runtime_kp": runtime_kp,
        "ephem_kp": ephem_kp,
        "root_cert": root_cert,
        "runtime_cert": runtime_cert,
        "ephem_cert": ephem_cert,
    }


class TestBreak04PKIAdversarial(unittest.TestCase):
    """8 tests adversariaux BREAK-04 sur PKI 3 niveaux, CRL et bout-en-bout sidecar."""

    def test_break_04_1_untrusted_or_rogue_root_rejected(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])

        rogue_kp = generate_p256_keypair()
        rogue_root = issue_certificate(
            issuer_keypair=rogue_kp,
            issuer_cert_id="ROGUE-ROOT",
            cert_id="ROGUE-ROOT",
            tier="ROOT",
            subject_id="rogue.ca",
            subject_role="root_ca",
            subject_keypair=rogue_kp,
            not_before_ts=fix["now"] - 600,
            not_after_ts=fix["now"] + 3600,
            allowed_scopes=("ca:issue",),
        )
        rogue_runtime = issue_certificate(
            issuer_keypair=rogue_kp,
            issuer_cert_id="ROGUE-ROOT",
            cert_id="ROGUE-RUNTIME",
            tier="RUNTIME",
            subject_id="rogue.runtime",
            subject_role="runtime_ca",
            subject_keypair=fix["runtime_kp"],
            not_before_ts=fix["now"] - 600,
            not_after_ts=fix["now"] + 3600,
            allowed_scopes=("proof:sign",),
        )
        with self.assertRaises(PKIValidationError) as ctx:
            verifier.verify_cert_chain([rogue_root, rogue_runtime], required_scope="proof:sign")
        self.assertEqual(ctx.exception.reason, "UNTRUSTED_ROOT")

    def test_break_04_2_expired_and_future_certificates_rejected(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])
        chain = [fix["root_cert"], fix["runtime_cert"], fix["ephem_cert"]]

        with self.assertRaises(PKIValidationError) as ctx_exp:
            verifier.verify_cert_chain(chain, required_scope="proof:sign", now_ts=fix["now"] + 10_000)
        self.assertEqual(ctx_exp.exception.reason, "CERT_EXPIRED")

        with self.assertRaises(PKIValidationError) as ctx_fut:
            verifier.verify_cert_chain(chain, required_scope="proof:sign", now_ts=fix["now"] - 2000)
        self.assertEqual(ctx_fut.exception.reason, "CERT_NOT_YET_VALID")

    def test_break_04_3_revoked_certificate_rejected(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])
        crl = issue_crl(
            root_keypair=fix["root_kp"],
            root_cert_id="ROOT-CA-01",
            crl_seq=1,
            revoked_cert_ids=["EPHEM-OP-01"],
            issued_at_ts=fix["now"],
        )
        newly = verifier.apply_crl(crl)
        self.assertEqual(newly, {"EPHEM-OP-01"})

        with self.assertRaises(PKIValidationError) as ctx:
            verifier.verify_cert_chain(
                [fix["root_cert"], fix["runtime_cert"], fix["ephem_cert"]],
                required_scope="proof:sign",
            )
        self.assertEqual(ctx.exception.reason, "CERT_REVOKED")

    def test_break_04_4_crl_rollback_attack_rejected(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])

        crl_2 = issue_crl(
            root_keypair=fix["root_kp"],
            root_cert_id="ROOT-CA-01",
            crl_seq=2,
            revoked_cert_ids=["EPHEM-OP-01"],
            issued_at_ts=fix["now"],
        )
        verifier.apply_crl(crl_2)

        crl_1_old = issue_crl(
            root_keypair=fix["root_kp"],
            root_cert_id="ROOT-CA-01",
            crl_seq=1,
            revoked_cert_ids=[],
            issued_at_ts=fix["now"] - 10,
        )
        with self.assertRaises(PKIValidationError) as ctx:
            verifier.apply_crl(crl_1_old)
        self.assertEqual(ctx.exception.reason, "CRL_ROLLBACK_DETECTED")
        self.assertIn("EPHEM-OP-01", verifier.revoked_cert_ids)

    def test_break_04_5_ai_role_forbidden_for_ratified_proof_and_human_ratify(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])
        ai_kp = generate_p256_keypair()
        ai_cert = issue_certificate(
            issuer_keypair=fix["runtime_kp"],
            issuer_cert_id="RUNTIME-CA-01",
            cert_id="EPHEM-AI-01",
            tier="EPHEMERAL",
            subject_id="ai.agent.worker",
            subject_role="ai_system_agent",
            subject_keypair=ai_kp,
            not_before_ts=fix["now"] - 600,
            not_after_ts=fix["now"] + 3600,
            allowed_scopes=("proof:sign", "human:ratify"),
        )
        chain = [fix["root_cert"], fix["runtime_cert"], ai_cert]

        # 1) Exclusion dure sur human:ratify
        with self.assertRaises(PKIValidationError) as ctx_rat:
            verifier.verify_cert_chain(chain, required_scope="human:ratify")
        self.assertEqual(ctx_rat.exception.reason, "AI_ROLE_FORBIDDEN")

        # 2) Exclusion dure sur preuve RATIFIEE (4) émise par une IA
        env = sign_proof_envelope(
            signer_keypair=ai_kp,
            signer_cert=ai_cert,
            cert_chain=chain,
            proof_payload={
                "proof_id": "P_AI_FORBIDDEN",
                "authority": 4,
                "admissible": True,
                "bound_subjects": ["C_AI"],
            },
        )
        with self.assertRaises(PKIValidationError) as ctx_prf:
            verifier.verify_signed_proof(env)
        self.assertEqual(ctx_prf.exception.reason, "AI_ROLE_FORBIDDEN")

    def test_break_04_6_scope_violation_and_proof_payload_tampering_rejected(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])
        limited_kp = generate_p256_keypair()
        limited_cert = issue_certificate(
            issuer_keypair=fix["runtime_kp"],
            issuer_cert_id="RUNTIME-CA-01",
            cert_id="EPHEM-LIMITED",
            tier="EPHEMERAL",
            subject_id="observer.1",
            subject_role="local_operator",
            subject_keypair=limited_kp,
            not_before_ts=fix["now"] - 600,
            not_after_ts=fix["now"] + 3600,
            allowed_scopes=("audit:read",),
        )
        chain = [fix["root_cert"], fix["runtime_cert"], limited_cert]

        env_bad_scope = sign_proof_envelope(
            signer_keypair=limited_kp,
            signer_cert=limited_cert,
            cert_chain=chain,
            proof_payload={"proof_id": "P_SCOPE", "authority": 3, "admissible": True, "bound_subjects": ["C1"]},
        )
        with self.assertRaises(PKIValidationError) as ctx_sc:
            verifier.verify_signed_proof(env_bad_scope)
        self.assertEqual(ctx_sc.exception.reason, "SCOPE_VIOLATION")

        # Altération de payload après signature valide
        good_chain = [fix["root_cert"], fix["runtime_cert"], fix["ephem_cert"]]
        env_good = sign_proof_envelope(
            signer_keypair=fix["ephem_kp"],
            signer_cert=fix["ephem_cert"],
            cert_chain=good_chain,
            proof_payload={"proof_id": "P_OK", "authority": 2, "admissible": True, "bound_subjects": ["C1"]},
        )
        tampered_dict = env_good.to_dict()
        tampered_dict["proof_payload"]["authority"] = 4
        with self.assertRaises(PKIValidationError) as ctx_sig:
            verifier.verify_signed_proof(SignedProofEnvelope.from_dict(tampered_dict))
        self.assertEqual(ctx_sig.exception.reason, "INVALID_PROOF_SIGNATURE")

    def test_break_04_7_governance_approval_rejects_unsigned_and_ai_accepts_human(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])
        chain = [fix["root_cert"], fix["runtime_cert"], fix["ephem_cert"]]

        unsigned = {
            "document_id": "SUPELA-AIMS-APPROVAL-001",
            "status": "AWAITING_HUMAN_SIGNATURE",
            "human_approver": "Jean-François Gadbois",
            "human_cert_id": None,
            "human_signature_b64": None,
            "signed_at_utc": None,
        }
        with self.assertRaises(PKIValidationError) as ctx_miss:
            verifier.verify_governance_approval(unsigned, chain)
        self.assertEqual(ctx_miss.exception.reason, "SIGNATURE_MISSING")

        # Signature test par rôle humain autorisé (en fixture de test uniquement)
        signed_rec = sign_governance_approval(
            human_keypair=fix["ephem_kp"],
            human_cert=fix["ephem_cert"],
            approval_record=unsigned,
            signed_at_utc="2026-12-01T12:00:00Z",
        )
        leaf = verifier.verify_governance_approval(signed_rec, chain)
        self.assertEqual(leaf.cert_id, "EPHEM-OP-01")

    def test_break_04_8_http_sidecar_signed_proof_and_crl_auto_retraction(self) -> None:
        fix = _build_pki_fixture()
        verifier = PKIVerifier(fix["root_cert"], clock=lambda: fix["now"])
        chain = [fix["root_cert"], fix["runtime_cert"], fix["ephem_cert"]]

        with tempfile.TemporaryDirectory() as tmpdir:
            server = SupelaSidecarServer(
                db_path=Path(tmpdir) / "pki_sidecar.sqlite3",
                host="127.0.0.1",
                port=0,
                pki_verifier=verifier,
            )
            host, port = server.start()
            base = f"http://{host}:{port}"
            try:
                env = sign_proof_envelope(
                    signer_keypair=fix["ephem_kp"],
                    signer_cert=fix["ephem_cert"],
                    cert_chain=chain,
                    proof_payload={
                        "proof_id": "P_SIGNED_01",
                        "authority": "RATIFIEE",
                        "admissible": True,
                        "bound_subjects": ["C_E2E"],
                    },
                )
                c1, r1 = _http_json(f"{base}/proofs/signed", env.to_dict())
                self.assertEqual(c1, 201)
                self.assertEqual(r1["signer_cert_id"], "EPHEM-OP-01")

                self.assertEqual(_http_json(f"{base}/conclusions", {"subject_id": "C_E2E", "required_proof_ids": ["P_SIGNED_01"]})[0], 201)
                self.assertEqual(_http_json(f"{base}/transitions", {"subject_id": "C_E2E", "target_state": "EVALUEE"})[0], 200)
                self.assertEqual(_http_json(f"{base}/transitions", {"subject_id": "C_E2E", "target_state": "AUTORISEE", "requested_authority": "TESTEE"})[0], 200)
                self.assertEqual(_http_json(f"{base}/transitions", {"subject_id": "C_E2E", "target_state": "RATIFIEE", "requested_authority": "RATIFIEE"})[0], 200)

                # Révocation du certificat feuille via CRL signée -> rétraction automatique AUTH-02 de C_E2E vers SUSPENDUE
                crl_1 = issue_crl(
                    root_keypair=fix["root_kp"],
                    root_cert_id="ROOT-CA-01",
                    crl_seq=1,
                    revoked_cert_ids=["EPHEM-OP-01"],
                    issued_at_ts=fix["now"],
                )
                c_crl, r_crl = _http_json(f"{base}/pki/crl", crl_1.to_dict())
                self.assertEqual(c_crl, 200)
                self.assertEqual(r_crl["auto_revoked_proofs"], ["P_SIGNED_01"])
                self.assertEqual(r_crl["retracted_events"], 1)
                self.assertEqual(server.engine.get_conclusion("C_E2E").state, DecisionState.SUSPENDUE)

                # Rollback CRL seq=0 rejeté (403 CRL_ROLLBACK_DETECTED)
                crl_0 = issue_crl(
                    root_keypair=fix["root_kp"],
                    root_cert_id="ROOT-CA-01",
                    crl_seq=0,
                    revoked_cert_ids=[],
                    issued_at_ts=fix["now"] - 10,
                )
                c_rb, r_rb = _http_json(f"{base}/pki/crl", crl_0.to_dict())
                self.assertEqual(c_rb, 403)
                self.assertEqual(r_rb["reason"], "CRL_ROLLBACK_DETECTED")

                # Nouvelle preuve signée avec certificat révoqué rejetée (403 CERT_REVOKED)
                env2 = sign_proof_envelope(
                    signer_keypair=fix["ephem_kp"],
                    signer_cert=fix["ephem_cert"],
                    cert_chain=chain,
                    proof_payload={
                        "proof_id": "P_SIGNED_02",
                        "authority": 4,
                        "admissible": True,
                        "bound_subjects": ["C_E2E"],
                    },
                )
                c_rev, r_rev = _http_json(f"{base}/proofs/signed", env2.to_dict())
                self.assertEqual(c_rev, 403)
                self.assertEqual(r_rev["reason"], "CERT_REVOKED")

                _, chain_status = _http_json(f"{base}/audit/chain", payload=None, method="GET")
                self.assertTrue(chain_status["chain_valid"])
                self.assertTrue(chain_status["signatures_valid"])
                self.assertFalse(chain_status["split_brain_detected"])
            finally:
                server.shutdown()


if __name__ == "__main__":
    unittest.main()
