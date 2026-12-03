# Checklist d'Audit ISO/IEC 42001 selon ISO 19011 — Projet Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — EN ATTENTE D'AUDITEUR INDÉPENDANT`  
> **Référentiels authentiques :** `ISO/IEC 42001:2023` (exigences AIMS), `ISO 19011:2018` (lignes directrices d'audit), `ISO/IEC 23894` (gestion des risques IA), `ISO/IEC 42005` (évaluation d'impact IA), Loi 25 (Québec).  
> *(Note : la mention « ISO/IEC 42002 » présente dans certains brouillons externes ne correspond pas à la norme de risques/impact ; utiliser `ISO/IEC 23894` et `ISO/IEC 42005`.)*

---

## Phase 1 — Planification et préparation de l'audit

| Contrôle ISO 19011 | Preuve locale Supela à vérifier | Commande / Artefact |
|---|---|---|
| **1.1 Périmètre & parties prenantes** | Délimitation `IN-SCOPE` / `OUT-OF-SCOPE`, contexte, parties intéressées | [AIMS_SCOPE.md](AIMS_SCOPE.md), [AIMS_CONTEXT.md](AIMS_CONTEXT.md), [INTERESTED_PARTIES.json](INTERESTED_PARTIES.json) |
| **1.2 Équipe d'audit & impartialité** | Auditeur indépendant distinct des auteurs et du futur certificateur | [INTERNAL_AUDIT_PROGRAM.md](INTERNAL_AUDIT_PROGRAM.md), [AUDIT_MANDATE_RFP_9_2.md](AUDIT_MANDATE_RFP_9_2.md) |
| **1.3 Revue documentaire préalable** | Politique, risques, SoA, AIA, processus, objectifs, ressources | [AI_POLICY.md](AI_POLICY.md), [AI_RISK_METHOD.md](AI_RISK_METHOD.md), [SoA.json](SoA.json), [AIA-001-SUPELA-GATEWAY.md](AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md) |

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
