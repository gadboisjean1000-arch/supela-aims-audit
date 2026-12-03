"""Porte fail-closed d'intégrité réseau et d'audit Supela (Manifeste SHA-256 + Registre + PKI + WAL).

Évalue simultanément :
1. L'intégrité SHA-256 du paquet scellé (MANIFEST_AIMS.sha256.json).
2. Le registre d'audit ISO/IEC 42001 (aucun statut COMPLIANT, inventaire des clauses OPEN).
3. L'approbation humaine cryptographique (GOVERNANCE_APPROVAL_RECORD.json via PKIVerifier).
4. Les justificatifs humains de compétence (COMPETENCE_REGISTER.json).
5. L'intégrité de la chaîne append-only / WAL / signatures ECDSA P-256 / absence de split-brain.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence

import seal_aims_manifest
from supela_pki import P256Certificate, PKIValidationError, PKIVerifier

BASE_DIR = Path(__file__).resolve().parent
INCLUDED_SUFFIXES = seal_aims_manifest.INCLUDED_SUFFIXES
EXCLUDED_DIRS = seal_aims_manifest.EXCLUDED_DIRS
EXCLUDED_FILENAMES = seal_aims_manifest.EXCLUDED_FILENAMES


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_repo_files(repo_dir: Path) -> Dict[str, str]:
    manifest_path = repo_dir / "MANIFEST_AIMS.sha256.json"
    entries: Dict[str, str] = {}
    for path in sorted(repo_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        if path == manifest_path or path.name in EXCLUDED_FILENAMES:
            continue
        if path.suffix.lower() not in INCLUDED_SUFFIXES:
            continue
        rel = path.relative_to(repo_dir).as_posix()
        entries[rel] = _sha256_file(path)
    return entries


def _bundle_digest(files: Dict[str, str]) -> str:
    canonical = json.dumps(files, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_directory_manifest(repo_dir: Path) -> Dict[str, Any]:
    """Vérifie le manifeste SHA-256 d'un répertoire Supela AIMS en mode fail-closed."""
    manifest_path = repo_dir / "MANIFEST_AIMS.sha256.json"
    if not manifest_path.is_file():
        return {"manifest_ok": False, "bundle_sha256": None, "manifest_error": "MANIFEST_MISSING"}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_files: Dict[str, str] = manifest.get("files", {})
        actual_files = _collect_repo_files(repo_dir)
        if set(expected_files.keys()) != set(actual_files.keys()):
            missing = sorted(set(expected_files.keys()) - set(actual_files.keys()))
            extra = sorted(set(actual_files.keys()) - set(expected_files.keys()))
            return {
                "manifest_ok": False,
                "bundle_sha256": manifest.get("bundle_sha256"),
                "manifest_error": f"FILE_SET_MISMATCH:missing={missing},extra={extra}",
            }
        mismatches = [k for k, v in expected_files.items() if actual_files.get(k) != v]
        if mismatches:
            return {
                "manifest_ok": False,
                "bundle_sha256": manifest.get("bundle_sha256"),
                "manifest_error": f"HASH_MISMATCH:{mismatches}",
            }
        actual_bundle = _bundle_digest(actual_files)
        if actual_bundle != manifest.get("bundle_sha256"):
            return {
                "manifest_ok": False,
                "bundle_sha256": manifest.get("bundle_sha256"),
                "manifest_error": "BUNDLE_HASH_MISMATCH",
            }
        return {
            "manifest_ok": True,
            "bundle_sha256": actual_bundle,
            "file_count": len(actual_files),
            "manifest_error": None,
        }
    except Exception as exc:
        return {"manifest_ok": False, "bundle_sha256": None, "manifest_error": f"MANIFEST_ERROR:{exc}"}


def evaluate_network_integrity(
    repo_dir: Path = BASE_DIR,
    *,
    ledger_status: Optional[Dict[str, Any]] = None,
    human_public_chain: Optional[Sequence[P256Certificate]] = None,
    pki_verifier: Optional[PKIVerifier] = None,
) -> Dict[str, Any]:
    """Évalue la porte d'intégrité réseau fail-closed avant toute promotion en production."""
    repo = Path(repo_dir)
    manifest_res = verify_directory_manifest(repo)

    # 2. Registre d'audit ISO/IEC 42001
    reg_path = repo / "audit_register.jsonl"
    open_clauses: List[str] = []
    partial_count = 0
    closed_count = 0
    evidenced_count = 0
    compliant_forbidden_found = False
    register_ok = False
    if reg_path.is_file():
        try:
            lines = [ln for ln in reg_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            for ln in lines:
                row = json.loads(ln)
                st = row.get("status")
                if st == "COMPLIANT":
                    compliant_forbidden_found = True
                elif st == "OPEN":
                    open_clauses.append(str(row.get("audit_id")))
                elif st == "PARTIAL":
                    partial_count += 1
                elif st == "CLOSED":
                    closed_count += 1
                elif st == "EVIDENCED":
                    evidenced_count += 1
            open_clauses.sort()
            register_ok = len(lines) > 0 and not compliant_forbidden_found
        except Exception:
            register_ok = False

    # 3. Approbation humaine cryptographique (Clauses 5.1 / 9.3)
    approval_path = repo / "GOVERNANCE_APPROVAL_RECORD.json"
    human_approval_verified = False
    human_approval_reason = "APPROVAL_FILE_MISSING"
    if approval_path.is_file():
        try:
            approval = json.loads(approval_path.read_text(encoding="utf-8"))
            sig = approval.get("human_signature_b64")
            if not isinstance(sig, str) or not sig.strip():
                human_approval_reason = "SIGNATURE_MISSING"
            elif human_public_chain is None:
                human_approval_reason = "HUMAN_TRUST_ANCHOR_MISSING"
            else:
                chain_list = list(human_public_chain)
                verifier = pki_verifier if pki_verifier is not None else PKIVerifier(chain_list[0])
                verifier.verify_governance_approval(approval, chain_list)
                human_approval_verified = True
                human_approval_reason = "VERIFIED"
        except PKIValidationError as err:
            human_approval_reason = err.reason
        except Exception as exc:
            human_approval_reason = f"APPROVAL_ERROR:{exc}"

    # 4. Compétences humaines (Clause 7.2)
    comp_path = repo / "COMPETENCE_REGISTER.json"
    competence_evidenced = False
    competence_count = 0
    if comp_path.is_file():
        try:
            comp = json.loads(comp_path.read_text(encoding="utf-8"))
            recs = comp.get("evidence_records", [])
            competence_count = len(recs) if isinstance(recs, list) else 0
            competence_evidenced = competence_count > 0
        except Exception:
            competence_evidenced = False

    # 5. Intégrité du journal WAL / Merkle (si fourni par sidecar)
    ledger_checked = ledger_status is not None
    ledger_ok = True
    if ledger_status is not None:
        ledger_ok = bool(
            ledger_status.get("chain_valid")
            and ledger_status.get("signatures_valid")
            and not ledger_status.get("split_brain_detected")
        )

    # Verdict fail-closed
    if not manifest_res["manifest_ok"]:
        verdict = "BLOCKED_MANIFEST_TAMPER"
        production_authorized = False
    elif not register_ok:
        verdict = "BLOCKED_REGISTER_INVALID"
        production_authorized = False
    elif ledger_checked and not ledger_ok:
        verdict = "BLOCKED_LEDGER_INTEGRITY"
        production_authorized = False
    elif not human_approval_verified or not competence_evidenced or len(open_clauses) > 0:
        verdict = "BLOCKED_AWAITING_HUMAN_GATES"
        production_authorized = False
    else:
        verdict = "READY_FOR_NETWORK_PROMOTION"
        production_authorized = True

    return {
        "verdict": verdict,
        "production_authorized": production_authorized,
        "manifest_ok": manifest_res["manifest_ok"],
        "bundle_sha256": manifest_res.get("bundle_sha256"),
        "manifest_error": manifest_res.get("manifest_error"),
        "register_ok": register_ok,
        "compliant_forbidden_found": compliant_forbidden_found,
        "open_clauses": open_clauses,
        "open_count": len(open_clauses),
        "partial_count": partial_count,
        "evidenced_count": evidenced_count,
        "closed_count": closed_count,
        "human_approval_verified": human_approval_verified,
        "human_approval_reason": human_approval_reason,
        "competence_evidenced": competence_evidenced,
        "competence_records_count": competence_count,
        "ledger_checked": ledger_checked,
        "ledger_ok": ledger_ok,
        "ledger_status": ledger_status,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Évalue la porte d'intégrité réseau Supela AIMS.")
    parser.add_argument("--repo-dir", default=str(BASE_DIR), help="Répertoire supela_aims_audit à inspecter")
    parser.add_argument(
        "--human-public-chain",
        default=None,
        help="Chemin vers human_pki_public_chain.json pour vérifier GOVERNANCE_APPROVAL_RECORD.json",
    )
    parser.add_argument(
        "--strict-production",
        action="store_true",
        help="Retourne le code 1 tant que production_authorized est False.",
    )
    args = parser.parse_args(argv)

    pub_chain: Optional[List[P256Certificate]] = None
    if args.human_public_chain:
        pub_data = json.loads(Path(args.human_public_chain).read_text(encoding="utf-8"))
        pub_chain = [P256Certificate.from_dict(c) for c in pub_data["cert_chain"]]

    report = evaluate_network_integrity(Path(args.repo_dir), human_public_chain=pub_chain)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not report["manifest_ok"] or not report["register_ok"]:
        return 1
    if args.strict_production and not report["production_authorized"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
