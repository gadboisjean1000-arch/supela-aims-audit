"""Générateur du registre d'audit Supela ↔ ISO/IEC 42001:2023 au format JSONL."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parent
REGISTER_PATH = BASE_DIR / "audit_register.jsonl"

ALLOWED_STATUSES = frozenset(
    {"OPEN", "PARTIAL", "EVIDENCED", "NONCONFORMITY", "NOT_APPLICABLE", "CLOSED"}
)

DISCLAIMER = (
    "Analyse d'alignement technique interne ; ne constitue pas une déclaration de conformité "
    "ni une certification ISO/IEC 42001:2023."
)


def build_audit_entries() -> List[Dict[str, Any]]:
    """Construit les 27 entrées d'audit (clauses 4.1 à 10.2) à partir des preuves locales."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    scope_exists = (BASE_DIR / "AIMS_SCOPE.md").is_file()
    context_exists = (BASE_DIR / "AIMS_CONTEXT.md").is_file()
    parties_exists = (BASE_DIR / "INTERESTED_PARTIES.json").is_file()
    matrix_exists = (BASE_DIR / "AUTHORITY_MATRIX.json").is_file()
    manifest_exists = (BASE_DIR / "MANIFEST_AIMS.sha256.json").is_file()
    events_exists = (BASE_DIR / "break_02_events.jsonl").is_file()
    p256_exists = (BASE_DIR / "supela_p256.py").is_file() and (BASE_DIR / "test_break_03.py").is_file()
    pki_exists = (BASE_DIR / "supela_pki.py").is_file() and (BASE_DIR / "test_break_04.py").is_file()
    process_map_exists = (BASE_DIR / "AIMS_PROCESS_MAP.json").is_file()
    policy_exists = (BASE_DIR / "AI_POLICY.md").is_file()
    risk_reg_exists = (BASE_DIR / "AI_RISK_REGISTER.jsonl").is_file()
    risk_method_exists = (BASE_DIR / "AI_RISK_METHOD.md").is_file()
    soa_exists = (BASE_DIR / "SoA.json").is_file()
    risk_treat_exists = (BASE_DIR / "RISK_TREATMENT.json").is_file()
    objectives_exists = (BASE_DIR / "AI_OBJECTIVES.json").is_file()
    resources_exists = (BASE_DIR / "AIMS_RESOURCES.json").is_file()
    competence_exists = (BASE_DIR / "COMPETENCE_REGISTER.json").is_file()
    awareness_exists = (BASE_DIR / "AWARENESS_LOG.jsonl").is_file()
    comm_exists = (BASE_DIR / "COMMUNICATION_PLAN.md").is_file()
    aia_exists = (BASE_DIR / "AI_IMPACT_ASSESSMENTS" / "AIA-001-SUPELA-GATEWAY.md").is_file()
    sidecar_exists = (BASE_DIR / "supela_sidecar.py").is_file()
    bench_exists = (BASE_DIR / "sidecar_benchmark_report.json").is_file()
    audit_prog_exists = (BASE_DIR / "INTERNAL_AUDIT_PROGRAM.md").is_file()
    iso19011_exists = (BASE_DIR / "ISO19011_AUDIT_CHECKLIST.md").is_file()
    mandate_exists = (BASE_DIR / "AUDIT_MANDATE_RFP_9_2.md").is_file()
    approval_exists = (BASE_DIR / "GOVERNANCE_APPROVAL_RECORD.json").is_file()
    approval_signed = False
    approval_cert_id = ""
    approval_review_ref = ""
    if approval_exists:
        try:
            app_data = json.loads((BASE_DIR / "GOVERNANCE_APPROVAL_RECORD.json").read_text(encoding="utf-8"))
            approval_signed = bool(
                app_data.get("status") == "HUMAN_SIGNED"
                and isinstance(app_data.get("human_signature_b64"), str)
                and app_data.get("human_signature_b64", "").strip()
            )
            approval_cert_id = str(app_data.get("human_cert_id") or "")
            approval_review_ref = str(app_data.get("direction_review_minutes_ref") or "")
        except Exception:
            approval_signed = False
    cli_exists = (BASE_DIR / "sign_governance_cli.py").is_file()
    gate_exists = (BASE_DIR / "audit_integrity_gate.py").is_file() and (
        BASE_DIR / "test_break_05_network_integrity.py"
    ).is_file()
    corrective_exists = (BASE_DIR / "CORRECTIVE_ACTION_LOG.jsonl").is_file()

    scope_obs = (
        "AIMS_SCOPE.md rédigé localement (v0.6.3-draft, non ratifié par la direction)"
        if scope_exists
        else "AIMS_SCOPE.md absent"
    )
    context_obs = (
        "AIMS_CONTEXT.md rédigé localement (v0.1.0-draft, non ratifié). Q-022 — voir quarantine/Q-022.md (NON_VERIFIABLE)"
        if context_exists
        else "AIMS_SCOPE.md partiel. Q-022 — voir quarantine/Q-022.md (NON_VERIFIABLE)"
    )
    parties_obs = (
        "INTERESTED_PARTIES.json rédigé localement (v0.1.0-draft, non ratifié) + AIMS_SCOPE.md"
        if parties_exists
        else "Section 4.3 de AIMS_SCOPE.md (liste candidate)"
    )
    matrix_obs = (
        "AUTHORITY_MATRIX.json rédigé localement (v0.1.0-draft, non ratifié) + supela_auth_engine.py + supela_pki.py"
        if matrix_exists
        else "supela_auth_engine.py (AUTH-01/02) + AIMS_SCOPE.md section 4.2"
    )
    doc_obs = (
        "Corpus versionné scellé dans MANIFEST_AIMS.sha256.json. break_02_events.jsonl et sidecar_benchmark_report.json sont des sorties de run non reproductibles, conservées hors manifeste."
        if manifest_exists
        else "Artefacts locaux présents dans supela_aims_audit"
    )
    events_obs = (
        "supela_auth_engine.py + supela_p256.py + supela_pki.py + test_break_01..04.py + break_02_events.jsonl exécutés localement"
        if (events_exists and p256_exists and pki_exists)
        else "supela_auth_engine.py + test_break_01.py + test_break_02.py"
    )
    sidecar_obs = (
        f"{events_obs} + supela_sidecar.py (/proofs/signed, /pki/crl) + sidecar_benchmark_report.json (run local hors manifeste, SQLite WAL + p50/p95/p99)"
        if (sidecar_exists and bench_exists)
        else events_obs
    )

    raw_rows = [
        (
            "AUD-4.1",
            "4.1",
            "Comprendre l'organisation et son contexte",
            "Corpus doctrinal Supela + séparation Espace A/B/C",
            "AIMS_CONTEXT.md (enjeux internes et externes)",
            context_obs,
            "PARTIAL",
            "AIMS_CONTEXT.md candidat rédigé ; approbation formelle et revue périodique manquantes",
            "P0",
        ),
        (
            "AUD-4.2",
            "4.2",
            "Comprendre les besoins et attentes des parties intéressées",
            "Identification humains / IA / auditeurs dans AIMS_SCOPE.md",
            "INTERESTED_PARTIES.json (parties intéressées et exigences)",
            parties_obs,
            "PARTIAL",
            "INTERESTED_PARTIES.json candidat rédigé ; validation formelle des exigences manquante",
            "P0",
        ),
        (
            "AUD-4.3",
            "4.3",
            "Déterminer le périmètre du système de management de l'IA",
            "Délimitation explicite IN-SCOPE / OUT-OF-SCOPE Supela",
            "AIMS_SCOPE.md approuvé et audité",
            scope_obs,
            "PARTIAL" if scope_exists else "OPEN",
            "Périmètre rédigé en brouillon candidat, en attente de ratification formelle",
            "P0",
        ),
        (
            "AUD-4.4",
            "4.4",
            "Système de management de l'IA (AIMS)",
            "AIMS_PROCESS_MAP.json + moteur, PKI, sidecar et registre JSONL",
            "AIMS_PROCESS_MAP.json et preuves d'exploitation continue",
            "AIMS_PROCESS_MAP.json + supela_auth_engine.py + supela_pki.py + supela_sidecar.py"
            if process_map_exists
            else "supela_auth_engine.py, BREAK-01, BREAK-02, audit_register.jsonl",
            "PARTIAL",
            "AIMS_PROCESS_MAP.json candidat rédigé ; approbation et exploitation continue en production manquantes",
            "P0",
        ),
        (
            "AUD-5.1",
            "5.1",
            "Leadership et engagement",
            "Autorité humaine finale reconnue + GOVERNANCE_APPROVAL_RECORD.json + sign_governance_cli.py",
            "Registre de décisions signé par la direction",
            (
                f"GOVERNANCE_APPROVAL_RECORD.json signé localement (status=HUMAN_SIGNED, human_cert_id={approval_cert_id}, review_ref={approval_review_ref})"
                if approval_signed
                else "GOVERNANCE_APPROVAL_RECORD.json + sign_governance_cli.py prêts localement (status=AWAITING_HUMAN_SIGNATURE, human_signature_b64=null)"
                if (approval_exists and cli_exists)
                else "Aucune décision de direction signée enregistrée dans supela_aims_audit"
            ),
            "PARTIAL" if approval_signed else "OPEN",
            (
                "Validation par audit indépendant (AUD-9.2) et cycle périodique de gouvernance encore requis"
                if approval_signed
                else "Signature humaine réelle et engagement formel de la direction attendus"
            ),
            "P0",
        ),
        (
            "AUD-5.2",
            "5.2",
            "Politique relative à l'IA",
            "AI_POLICY.md + principes Supela (non-amplification, rétraction, exclusion IA)",
            "AI_POLICY.md approuvée, communiquée et révisée",
            "AI_POLICY.md rédigé localement (v0.1.0-draft, non ratifié par la direction)"
            if policy_exists
            else "Principes exprimés dans AIMS_SCOPE.md et Ω-NOR-007 (non ratifié)",
            "PARTIAL",
            "AI_POLICY.md candidat rédigé ; approbation formelle et diffusion attestée manquantes",
            "P3",
        ),
        (
            "AUD-5.3",
            "5.3",
            "Rôles, responsabilités et autorités au sein de l'organisme",
            "AUTH-01 + séparation producteur / preuve / autorité humaine + PKI exclusion IA",
            "AUTHORITY_MATRIX.json + contrôles exécutables",
            matrix_obs,
            "PARTIAL",
            "AUTHORITY_MATRIX.json candidat rédigé ; approbation et délégations officielles de direction manquantes",
            "P0",
        ),
        (
            "AUD-6.1.1",
            "6.1.1",
            "Actions face aux risques et opportunités (généralités)",
            "AI_RISK_REGISTER.jsonl + modèle fail-closed AUTHORITY_ORIGIN_BREACH",
            "AI_RISK_REGISTER.jsonl approuvé",
            "AI_RISK_REGISTER.jsonl (6 risques + 2 opportunités) généré localement"
            if risk_reg_exists
            else "Refus fail-closed implémenté dans supela_auth_engine.py",
            "PARTIAL",
            "AI_RISK_REGISTER.jsonl candidat produit ; revue et approbation périodiques manquantes",
            "P1",
        ),
        (
            "AUD-6.1.2",
            "6.1.2",
            "Processus d'appréciation des risques liés à l'IA",
            "AI_RISK_METHOD.md + BREAK-01, BREAK-02, BREAK-03 et BREAK-04",
            "AI_RISK_METHOD.md + résultats d'évaluation de risques",
            f"AI_RISK_METHOD.md + {events_obs}" if risk_method_exists else events_obs,
            "PARTIAL",
            "AI_RISK_METHOD.md candidat rédigé ; approbation par la direction et cycle périodique manquants",
            "P1",
        ),
        (
            "AUD-6.1.3",
            "6.1.3",
            "Traitement des risques et Déclaration d'Applicabilité (SoA)",
            "AUTH-01, AUTH-02, ECDSA P-256 + SoA.json + RISK_TREATMENT.json",
            "SoA.json + RISK_TREATMENT.json approuvés",
            "SoA.json (38 identifiants Annexe A, dont 18 NON_TRANCHEE) + RISK_TREATMENT.json (6 risques). Le décompte antérieur « 20 contrôles » est dans quarantine/Q-034.md."
            if (soa_exists and risk_treat_exists)
            else "Contrôles candidats implémentés en code ; SoA/traitement absents",
            "PARTIAL" if (soa_exists and risk_treat_exists) else "OPEN",
            "SoA.json et RISK_TREATMENT.json candidats produits ; approbation formelle et contrôles organisationnels manquants",
            "P1",
        ),
        (
            "AUD-6.1.4",
            "6.1.4",
            "Processus d'évaluation des impacts des systèmes d'IA",
            "Gabarit AIA_TEMPLATE.md + dossier AIA-001-SUPELA-GATEWAY.md",
            "Méthode documentée + AI_IMPACT_ASSESSMENTS/",
            "AI_IMPACT_ASSESSMENTS/AIA_TEMPLATE.md + AIA-001-SUPELA-GATEWAY.md rédigés localement"
            if aia_exists
            else "Non établie dans le périmètre local",
            "PARTIAL" if aia_exists else "OPEN",
            "Processus et AIA-001 candidats rédigés ; revue humaine formelle et validation parties intéressées manquantes",
            "P1",
        ),
        (
            "AUD-6.2",
            "6.2",
            "Objectifs relatifs à l'IA et planification",
            "AI_OBJECTIVES.json + invariants exécutables AUTH-01/02, PKI et sidecar",
            "AI_OBJECTIVES.json approuvé (responsables, échéances, indicateurs)",
            "AI_OBJECTIVES.json (5 objectifs mesurables) + test_break_01..04.py + sidecar_benchmark_report.json"
            if objectives_exists
            else "Invariants techniques vérifiés par test_break_01.py et test_break_02.py",
            "PARTIAL",
            "AI_OBJECTIVES.json candidat produit ; approbation formelle et échéances organisationnelles manquantes",
            "P3",
        ),
        (
            "AUD-6.3",
            "6.3",
            "Planification des modifications",
            "AUTH-02 (recalcul après modification de preuve) + CRL anti-rollback + journal append-only",
            "AUTH-02 + registre de changements planifiés",
            events_obs,
            "PARTIAL",
            "Procédure formelle d'autorisation et de suivi des changements AIMS manquante",
            "P2",
        ),
        (
            "AUD-7.1",
            "7.1",
            "Ressources",
            "AIMS_RESOURCES.json + architecture 0$ PMU stdlib Python 3 locale",
            "AIMS_RESOURCES.json approuvé",
            "AIMS_RESOURCES.json rédigé localement (ressources techniques 0$ PMU et rôles humains identifiés)"
            if resources_exists
            else "Environnement Python local exécutable vérifié",
            "PARTIAL",
            "AIMS_RESOURCES.json candidat produit ; budgétisation HSM et affectation auditeur indépendant manquantes",
            "P3",
        ),
        (
            "AUD-7.2",
            "7.2",
            "Compétences",
            "Critères définis dans COMPETENCE_REGISTER.json + saisie locale via sign_governance_cli.py",
            "COMPETENCE_REGISTER.json avec attestations/formations réelles",
            "COMPETENCE_REGISTER.json + sign_governance_cli.py prêts localement (status=AWAITING_HUMAN_EVIDENCE, evidence_records=[])"
            if (competence_exists and cli_exists)
            else "Non établi",
            "OPEN",
            "Preuves humaines de compétence, formation et qualification des rôles manquantes",
            "P3",
        ),
        (
            "AUD-7.3",
            "7.3",
            "Sensibilisation",
            "AWARENESS_LOG.jsonl + doctrine documentée (AI_POLICY.md, AIMS_SCOPE.md)",
            "Attestations et journaux de sensibilisation signés",
            "AWARENESS_LOG.jsonl initialisé localement (human_attestations_count=0)"
            if awareness_exists
            else "Documentation locale présente ; aucune attestation humaine collectée",
            "PARTIAL",
            "Attestations humaines de prise de connaissance de la politique IA manquantes",
            "P3",
        ),
        (
            "AUD-7.4",
            "7.4",
            "Communication",
            "COMMUNICATION_PLAN.md + motifs structurés dans événements HTTP/JSONL",
            "COMMUNICATION_PLAN.md approuvé",
            "COMMUNICATION_PLAN.md rédigé localement + codes d'erreur structurés supela_sidecar.py"
            if comm_exists
            else "Motifs et provenances émis en JSONL par supela_auth_engine.py",
            "PARTIAL",
            "COMMUNICATION_PLAN.md candidat rédigé ; validation par la direction manquante",
            "P3",
        ),
        (
            "AUD-7.5",
            "7.5",
            "Informations documentées",
            "Fichiers locaux versionnés, journal append-only et empreintes SHA-256",
            "Contrôle documentaire complet (versions, approbations, accès, conservation)",
            doc_obs,
            "PARTIAL",
            "Procédure formelle d'approbation, de contrôle d'accès et de rétention manquante",
            "P3",
        ),
        (
            "AUD-8.1",
            "8.1",
            "Planification et maîtrise opérationnelles",
            "Graphe de transitions explicite + garde AUTH-01/02 + PKI/CRL + sidecar WAL",
            "Procédures opérationnelles + traces d'exécution complètes",
            sidecar_obs,
            "PARTIAL",
            "Couverture opérationnelle limitée au sidecar loopback local (pas d'exploitation multi-nœuds ni HSM)",
            "P2",
        ),
        (
            "AUD-8.2",
            "8.2",
            "Appréciation des risques liés à l'IA (exécution)",
            "Exécutions adversariales BREAK-01..04 + recalcul dynamique AUTH-02",
            "Calendrier, déclencheurs et rapports d'exécution périodiques",
            events_obs,
            "PARTIAL",
            "Exécutions ponctuelles sans calendrier périodique ni procédure complète",
            "P2",
        ),
        (
            "AUD-8.3",
            "8.3",
            "Traitement des risques liés à l'IA (exécution)",
            "Blocage effectif AUTHORITY_ORIGIN_BREACH, ECDSA P-256, PKI/CRL et rétraction vers SUSPENDUE",
            "Événements de traitement couvrant l'ensemble du plan de traitement",
            sidecar_obs,
            "PARTIAL",
            "Plan de traitement (RISK_TREATMENT.json) encore candidat et non ratifié",
            "P2",
        ),
        (
            "AUD-8.4",
            "8.4",
            "Évaluation des impacts des systèmes d'IA (exécution)",
            "Exécution initiale AIA-001 sur la passerelle Supela",
            "Dossiers d'impact documentés et actualisés",
            "AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md rédigé localement (non approuvé)"
            if aia_exists
            else "Non établie",
            "PARTIAL" if aia_exists else "OPEN",
            "AIA-001 candidat produit ; validation de direction et cycle de mise à jour manquants",
            "P1",
        ),
        (
            "AUD-9.1",
            "9.1",
            "Surveillance, mesurage, analyse et évaluation",
            "BREAK-01..05, porte audit_integrity_gate.py (/audit/integrity), métrologie p50/p95/p99",
            "Programme de surveillance, métriques, fréquence et critères d'analyse",
            f"{sidecar_obs} + audit_integrity_gate.py" if gate_exists else sidecar_obs,
            "PARTIAL",
            "Surveillance continue en production absente (bancs et porte d'intégrité exécutés localement)",
            "P4",
        ),
        (
            "AUD-9.2",
            "9.2",
            "Audit interne",
            "INTERNAL_AUDIT_PROGRAM.md + ISO19011_AUDIT_CHECKLIST.md + AUDIT_MANDATE_RFP_9_2.md",
            "Programme d'audit interne exécuté et signé par auditeur indépendant",
            "INTERNAL_AUDIT_PROGRAM.md + ISO19011_AUDIT_CHECKLIST.md + AUDIT_MANDATE_RFP_9_2.md prêts localement (en attente d'auditeur indépendant)"
            if (audit_prog_exists and iso19011_exists and mandate_exists)
            else "audit_register.jsonl généré ; aucune indépendance d'audit établie",
            "OPEN",
            "Désignation d'un auditeur indépendant et exécution/rapport d'audit interne manquants",
            "P4",
        ),
        (
            "AUD-9.3",
            "9.3",
            "Revue de direction",
            "GOVERNANCE_APPROVAL_RECORD.json + sign_governance_cli.py + entrées de revue",
            "Comptes-rendus et décisions signées de revue de direction",
            (
                f"GOVERNANCE_APPROVAL_RECORD.json signé localement (status=HUMAN_SIGNED, human_cert_id={approval_cert_id}, review_ref={approval_review_ref})"
                if approval_signed
                else "GOVERNANCE_APPROVAL_RECORD.json + sign_governance_cli.py prêts localement (direction_review_minutes_ref=null, human_signature_b64=null)"
                if (approval_exists and cli_exists)
                else "Non établie"
            ),
            "PARTIAL" if approval_signed else "OPEN",
            (
                "Vérification par audit indépendant (AUD-9.2) et procès-verbaux détaillés périodiques encore requis"
                if approval_signed
                else "Tenue réelle de la revue de direction et signature humaine attendues"
            ),
            "P4",
        ),
        (
            "AUD-10.1",
            "10.1",
            "Amélioration continue",
            "CORRECTIVE_ACTION_LOG.jsonl + réouverture encadrée sans effacement historique",
            "Historique de révision et indicateurs d'amélioration continue",
            "CORRECTIVE_ACTION_LOG.jsonl (NC-001..003) + test_break_01..04.py"
            if corrective_exists
            else "Non-effacement historique démontré dans test_break_01.py et test_break_02.py",
            "PARTIAL",
            "Processus organisationnel mesuré et périodique d'amélioration continue manquant",
            "P4",
        ),
        (
            "AUD-10.2",
            "10.2",
            "Non-conformité et actions correctives",
            "CORRECTIVE_ACTION_LOG.jsonl + détection breaches + retest BREAK-01..04",
            "Enregistrements NC + analyse de cause + action corrective + retest",
            f"CORRECTIVE_ACTION_LOG.jsonl + {sidecar_obs}" if corrective_exists else sidecar_obs,
            "PARTIAL",
            "Workflow organisationnel complet d'action corrective approuvé par la direction à formaliser",
            "P4",
        ),
    ]

    entries: List[Dict[str, Any]] = []
    for audit_id, clause, title, control, req_ev, obs_ev, status, gap, prio in raw_rows:
        if status not in ALLOWED_STATUSES:
            raise ValueError(f"Statut interdit : {status}")
        entries.append(
            {
                "audit_id": audit_id,
                "clause": clause,
                "title": title,
                "supela_control": control,
                "required_evidence": req_ev,
                "observed_evidence": obs_ev,
                "status": status,
                "gap": gap,
                "action_priority": prio,
                "updated_at": now,
                "normative_disclaimer": DISCLAIMER,
            }
        )
    return entries


def main() -> int:
    entries = build_audit_entries()
    with REGISTER_PATH.open("w", encoding="utf-8", newline="\n") as fh:
        for entry in entries:
            fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")

    counts: Dict[str, int] = {}
    for e in entries:
        counts[e["status"]] = counts.get(e["status"], 0) + 1

    print(
        json.dumps(
            {
                "status": "GENERATED",
                "output_file": str(REGISTER_PATH),
                "total_entries": len(entries),
                "status_counts": counts,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
