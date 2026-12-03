"""CLI locale de signature humaine, gestion de PKI directionnelle et saisie des compétences.

À exécuter uniquement par l'autorité humaine responsable (jamais par un agent IA).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional

from supela_p256 import generate_p256_keypair, keypair_from_private_int
from supela_pki import (
    P256Certificate,
    PKIValidationError,
    PKIVerifier,
    issue_certificate,
    sign_governance_approval,
)

REPO_ROOT = Path(__file__).resolve().parent


def _utc_rfc3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_inside_repo(target: Path) -> bool:
    try:
        resolved = target.resolve()
        return resolved == REPO_ROOT or resolved.is_relative_to(REPO_ROOT)
    except Exception:
        return True


def cmd_init_human_pki(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    if _is_inside_repo(out_dir) and not args.allow_in_repo:
        print(
            json.dumps(
                {
                    "status": "REJECTED",
                    "reason": "PRIVATE_KEYS_FORBIDDEN_IN_REPO",
                    "message": "Stockez votre PKI privée humaine hors de supela_aims_audit (ex. C:\\Users\\Group\\supela_human_keys).",
                },
                ensure_ascii=False,
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)
    now_ts = time.time()
    root_kp = generate_p256_keypair()
    runtime_kp = generate_p256_keypair()
    human_kp = generate_p256_keypair()

    root_cert = issue_certificate(
        issuer_keypair=root_kp,
        issuer_cert_id="HUMAN-ROOT-CA-01",
        cert_id="HUMAN-ROOT-CA-01",
        tier="ROOT",
        subject_id="supela.human.root.ca",
        subject_role="root_ca",
        subject_keypair=root_kp,
        not_before_ts=now_ts - 60,
        not_after_ts=now_ts + 86400 * 365 * 5,
        allowed_scopes=("ca:issue", "crl:sign"),
    )
    runtime_cert = issue_certificate(
        issuer_keypair=root_kp,
        issuer_cert_id="HUMAN-ROOT-CA-01",
        cert_id="HUMAN-RUNTIME-CA-01",
        tier="RUNTIME",
        subject_id="supela.human.runtime.ca",
        subject_role="runtime_ca",
        subject_keypair=runtime_kp,
        not_before_ts=now_ts - 60,
        not_after_ts=now_ts + 86400 * 365 * 2,
        allowed_scopes=("ca:issue", "proof:sign", "human:ratify"),
    )
    human_cert = issue_certificate(
        issuer_keypair=runtime_kp,
        issuer_cert_id="HUMAN-RUNTIME-CA-01",
        cert_id="HUMAN-DIR-APPROVER-01",
        tier="EPHEMERAL",
        subject_id=str(args.approver),
        subject_role="human_authority_direction",
        subject_keypair=human_kp,
        not_before_ts=now_ts - 60,
        not_after_ts=now_ts + 86400 * 365,
        allowed_scopes=("proof:sign", "human:ratify"),
    )

    chain_dicts = [root_cert.to_dict(), runtime_cert.to_dict(), human_cert.to_dict()]
    priv_path = out_dir / "human_pki_private.json"
    pub_path = out_dir / "human_pki_public_chain.json"

    priv_bundle = {
        "approver": str(args.approver),
        "human_cert_id": human_cert.cert_id,
        "human_private_int": str(human_kp.private_int),
        "cert_chain": chain_dicts,
    }
    pub_bundle = {
        "approver": str(args.approver),
        "human_cert_id": human_cert.cert_id,
        "cert_chain": chain_dicts,
    }
    priv_path.write_text(
        json.dumps(priv_bundle, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    pub_path.write_text(
        json.dumps(pub_bundle, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    print(
        json.dumps(
            {
                "status": "PKI_INITIALIZED",
                "private_bundle": str(priv_path),
                "public_chain": str(pub_path),
                "human_cert_id": human_cert.cert_id,
                "key_fingerprint": human_cert.key_fingerprint,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def cmd_sign_approval(args: argparse.Namespace) -> int:
    approval_path = Path(args.approval_file)
    key_bundle_path = Path(args.key_bundle)
    if not approval_path.is_file():
        print(f"Fichier introuvable : {approval_path}", file=sys.stderr)
        return 1
    if not key_bundle_path.is_file():
        print(f"Trousseau introuvable : {key_bundle_path}", file=sys.stderr)
        return 1

    if not args.confirm_human_review:
        answer = input("Confirmez-vous avoir relu et approuvé l'ensemble du périmètre AIMS ? Tapez 'OUI' : ").strip()
        if answer != "OUI":
            print("Signature annulée par l'opérateur humain.", file=sys.stderr)
            return 1

    bundle = json.loads(key_bundle_path.read_text(encoding="utf-8"))
    certs = [P256Certificate.from_dict(c) for c in bundle["cert_chain"]]
    human_kp = keypair_from_private_int(int(bundle["human_private_int"]))
    human_cert = certs[-1]

    record = json.loads(approval_path.read_text(encoding="utf-8"))
    record["direction_review_minutes_ref"] = str(args.review_ref)
    signed = sign_governance_approval(
        human_keypair=human_kp,
        human_cert=human_cert,
        approval_record=record,
        signed_at_utc=_utc_rfc3339(),
    )

    verifier = PKIVerifier(certs[0])
    verifier.verify_governance_approval(signed, certs)

    approval_path.write_text(
        json.dumps(signed, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        json.dumps(
            {
                "status": "SIGNED_AND_VERIFIED",
                "approval_file": str(approval_path),
                "human_cert_id": signed["human_cert_id"],
                "signed_at_utc": signed["signed_at_utc"],
                "direction_review_minutes_ref": signed["direction_review_minutes_ref"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def cmd_verify_approval(args: argparse.Namespace) -> int:
    approval_path = Path(args.approval_file)
    pub_chain_path = Path(args.public_chain)
    if not approval_path.is_file() or not pub_chain_path.is_file():
        print("Fichier introuvable pour vérification.", file=sys.stderr)
        return 1

    pub_bundle = json.loads(pub_chain_path.read_text(encoding="utf-8"))
    certs = [P256Certificate.from_dict(c) for c in pub_bundle["cert_chain"]]
    record = json.loads(approval_path.read_text(encoding="utf-8"))

    try:
        verifier = PKIVerifier(certs[0])
        leaf = verifier.verify_governance_approval(record, certs)
    except PKIValidationError as err:
        print(
            json.dumps(
                {"status": "APPROVAL_INVALID", "error": err.code, "reason": err.reason, "message": str(err)},
                ensure_ascii=False,
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    print(
        json.dumps(
            {
                "status": "APPROVAL_VALID",
                "human_cert_id": leaf.cert_id,
                "subject_id": leaf.subject_id,
                "subject_role": leaf.subject_role,
                "signed_at_utc": record.get("signed_at_utc"),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def cmd_add_competence(args: argparse.Namespace) -> int:
    reg_path = Path(args.register_file)
    if not reg_path.is_file():
        print(f"Registre introuvable : {reg_path}", file=sys.stderr)
        return 1
    reg: Dict[str, Any] = json.loads(reg_path.read_text(encoding="utf-8"))
    records: List[Dict[str, Any]] = list(reg.get("evidence_records", []))
    entry = {
        "record_id": f"COMP-{len(records) + 1:03d}",
        "role_id": str(args.role),
        "person": str(args.person),
        "credential": str(args.credential),
        "evidence_ref": str(args.evidence_ref),
        "recorded_at_utc": _utc_rfc3339(),
    }
    records.append(entry)
    reg["evidence_records"] = records
    reg["status"] = "HUMAN_EVIDENCE_RECORDED"
    reg["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    reg_path.write_text(
        json.dumps(reg, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"status": "COMPETENCE_ADDED", "entry": entry}, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Outil local de signature humaine et compétences Supela AIMS.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-human-pki", help="Génère une PKI humaine 3 niveaux hors du dépôt.")
    p_init.add_argument("--out-dir", required=True, help="Répertoire de sortie hors supela_aims_audit")
    p_init.add_argument("--approver", default="Jean-François Gadbois", help="Nom de l'autorité humaine")
    p_init.add_argument("--allow-in-repo", action="store_true", help=argparse.SUPPRESS)
    p_init.set_defaults(func=cmd_init_human_pki)

    p_sign = sub.add_parser("sign-approval", help="Signe GOVERNANCE_APPROVAL_RECORD.json après revue humaine.")
    p_sign.add_argument("--key-bundle", required=True, help="Chemin vers human_pki_private.json")
    p_sign.add_argument("--approval-file", required=True, help="Chemin vers GOVERNANCE_APPROVAL_RECORD.json")
    p_sign.add_argument("--review-ref", required=True, help="Référence du procès-verbal de revue de direction")
    p_sign.add_argument("--confirm-human-review", action="store_true", help="Confirme explicitement la revue humaine")
    p_sign.set_defaults(func=cmd_sign_approval)

    p_ver = sub.add_parser("verify-approval", help="Vérifie la signature humaine d'un GOVERNANCE_APPROVAL_RECORD.json.")
    p_ver.add_argument("--public-chain", required=True, help="Chemin vers human_pki_public_chain.json")
    p_ver.add_argument("--approval-file", required=True, help="Chemin vers GOVERNANCE_APPROVAL_RECORD.json")
    p_ver.set_defaults(func=cmd_verify_approval)

    p_comp = sub.add_parser("add-competence", help="Ajoute un justificatif de compétence humaine dans COMPETENCE_REGISTER.json.")
    p_comp.add_argument("--register-file", required=True, help="Chemin vers COMPETENCE_REGISTER.json")
    p_comp.add_argument("--role", required=True, choices=["human_authority_direction", "local_operator", "independent_auditor"])
    p_comp.add_argument("--person", required=True, help="Nom de la personne")
    p_comp.add_argument("--credential", required=True, help="Titre / certification / formation")
    p_comp.add_argument("--evidence-ref", required=True, help="Référence ou identifiant du justificatif")
    p_comp.set_defaults(func=cmd_add_competence)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
