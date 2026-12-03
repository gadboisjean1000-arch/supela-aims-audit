# Checklist locale d'audit ISO/IEC 42001 — référence ISO 19011:2026, non réécrite ni vérifiée contre cette édition — Projet Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — EN ATTENTE D'AUDITEUR INDÉPENDANT`  
> **Référentiels :** `ISO/IEC 42001:2023` (exigences AIMS ; édition courante, aucun amendement recensé), `ISO 19011:2026` (lignes directrices d'audit), `ISO/IEC 23894:2023` (gestion des risques IA), `ISO/IEC 42005:2025` (évaluation d'impact IA).  
> L'en-tête d'origine est conservé intact : [Q-011](quarantine/Q-011.md). `ISO 19011:2018` est FAUX comme édition courante (retirée le 2026-05-27). `ISO/IEC 23894` et `ISO/IEC 42005` sans année étaient incomplets ; les éditions ci-dessus sont les textes publiés. Loi 25 : [Q-014](quarantine/Q-014.md) (FAUX comme critère de cette liste).  
> Cette liste n'a pas été réécrite pour ISO 19011:2026. Elle n'est pas une checklist certifiée. Un résumé public (ASCB) parle d'ajouts sur l'audit à distance et les outils d'IA dans la compétence de l'auditeur ; ce dépôt ne contient pas le texte de la norme pour le confirmer phrase à phrase.  
> La note d'origine sur « ISO/IEC 42002 » est exacte sur le fond et conservée dans [Q-011](quarantine/Q-011.md) : ce numéro n'est pas la norme de risque ni d'impact. Aucune ISO/IEC 42002 ne figure au catalogue ISO/IEC JTC 1/SC 42 consulté. Le risque est ISO/IEC 23894:2023. L'impact est ISO/IEC 42005:2025.

---

## Phase 1 — Planification et préparation de l'audit

| Repère local ([Q-013](quarantine/Q-013.md)) | Preuve locale Supela à vérifier | Commande / Artefact |
|---|---|---|
| [Q-013](quarantine/Q-013.md) | Délimitation `IN-SCOPE` / `OUT-OF-SCOPE`, contexte, parties intéressées | [AIMS_SCOPE.md](AIMS_SCOPE.md), [AIMS_CONTEXT.md](AIMS_CONTEXT.md), [INTERESTED_PARTIES.json](INTERESTED_PARTIES.json) |
| [Q-013](quarantine/Q-013.md) | Auditeur indépendant distinct des auteurs et du futur certificateur | [INTERNAL_AUDIT_PROGRAM.md](INTERNAL_AUDIT_PROGRAM.md), [AUDIT_MANDATE_RFP_9_2.md](AUDIT_MANDATE_RFP_9_2.md) |
| [Q-013](quarantine/Q-013.md) | Politique, risques, SoA, AIA, processus, objectifs, ressources | [AI_POLICY.md](AI_POLICY.md), [AI_RISK_METHOD.md](AI_RISK_METHOD.md), [SoA.json](SoA.json), [AIA-001-SUPELA-GATEWAY.md](AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md) |

---

## Phase 2 — Ouverture et collecte des preuves objectives

| Domaine vérifié | Vérification exécutable | Attendu fail-closed |
|---|---|---|
| **A. Gouvernance & rôles (`5.1`, `5.3`)** | Contrôle de [AUTHORITY_MATRIX.json](AUTHORITY_MATRIX.json) et [GOVERNANCE_APPROVAL_RECORD.json](GOVERNANCE_APPROVAL_RECORD.json) | `AI_ROLE_FORBIDDEN` sur `human:ratify` ; signature humaine vérifiée (`verify-approval`) |
| **B. Risques & impacts (`6.1.1`..`6.1.4`, `8.4`)** | Revue de [AI_RISK_REGISTER.jsonl](AI_RISK_REGISTER.jsonl), [RISK_TREATMENT.json](RISK_TREATMENT.json), `AIA-001` | Scores résiduels bornés ; procédure d'arrêt d'urgence ($\Pi_0$ / `SUSPENDUE`) |
| **C. Exécution & traçabilité (`8.1`..`8.3`, `9.1`)** | `python -m unittest discover -s . -p "test_*.py" -v` + `run_break_02.py` + `run_sidecar_benchmark.py` | `BREAK-01..05` PASS, `chain_valid=true`, `signatures_valid=true`, `split_brain_detected=false` |
| **D. Intégrité du lot & réseau (`7.5`)** | `python seal_aims_manifest.py --verify` + `python audit_integrity_gate.py` + `GET /audit/integrity` | `manifest_ok=true`, zéro altération SHA-256, verdict fail-closed cohérent |
| **E. Compétences & sensibilisation (`7.2`, `7.3`)** | Inspection de [COMPETENCE_REGISTER.json](COMPETENCE_REGISTER.json) et [AWARENESS_LOG.jsonl](AWARENESS_LOG.jsonl) | Justificatifs humains réels saisis (aucune attestation simulée) |

---

## Phases 3 à 5 — Évaluation, rapport, clôture et suivi (`10.1`, `10.2`)

1. **Qualification honnête :** vérifier dans [audit_register.jsonl](audit_register.jsonl) l'absence totale de `COMPLIANT` et de `CLOSED`. Les seules clauses `OPEN` sont `AUD-7.2` et `AUD-9.2`. `AUD-5.1` et `AUD-9.3` sont `PARTIAL` : une signature locale est présente, elle ne clôt pas ces clauses et ne vaut pas certification.
2. **Rapport d'audit (`9.2`) :** rapport indépendant signé par l'auditeur qualifié.
3. **Actions correctives (`10.2`) :** consignation des constats et retests reproductibles dans [CORRECTIVE_ACTION_LOG.jsonl](CORRECTIVE_ACTION_LOG.jsonl).
4. **Porte d'intégrité réseau finale :** `python audit_integrity_gate.py --strict-production` retourne `1` tant que `production_authorized` est faux. Le code bloque si le manifeste est invalide, si une clause du registre est `OPEN`, si `evidence_records` est vide, ou si la signature humaine n'est pas vérifiée avec la chaîne publique (raison `HUMAN_TRUST_ANCHOR_MISSING` lorsque cette chaîne est absente du dépôt).
