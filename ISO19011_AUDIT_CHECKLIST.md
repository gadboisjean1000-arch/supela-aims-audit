# Checklist d'Audit ISO/IEC 42001 selon ISO 19011 — Projet Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — EN ATTENTE D'AUDITEUR INDÉPENDANT`  
> **Référentiels authentiques :** `ISO/IEC 42001:2023` (exigences AIMS), `ISO 19011:2018` (lignes directrices d'audit), `ISO/IEC 23894` (gestion des risques IA), `ISO/IEC 42005` (évaluation d'impact IA), Loi 25 (Québec).  
> *(Note : la mention « ISO/IEC 42002 » présente dans certains brouillons externes ne correspond pas à la norme de risques/impact ; utiliser `ISO/IEC 23894` et `ISO/IEC 42005`.)*

---

## Phase 1 — Planification et préparation de l'audit

| Contrôle ISO 19011 | Preuve locale Supela à vérifier | Commande / Artefact |
|---|---|---|
| **1.1 Périmètre & parties prenantes** | Délimitation `IN-SCOPE` / `OUT-OF-SCOPE`, contexte, parties intéressées | [AIMS_SCOPE.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AIMS_SCOPE.md), [AIMS_CONTEXT.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AIMS_CONTEXT.md), [INTERESTED_PARTIES.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/INTERESTED_PARTIES.json) |
| **1.2 Équipe d'audit & impartialité** | Auditeur indépendant distinct des auteurs et du futur certificateur | [INTERNAL_AUDIT_PROGRAM.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/INTERNAL_AUDIT_PROGRAM.md), [AUDIT_MANDATE_RFP_9_2.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AUDIT_MANDATE_RFP_9_2.md) |
| **1.3 Revue documentaire préalable** | Politique, risques, SoA, AIA, processus, objectifs, ressources | [AI_POLICY.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AI_POLICY.md), [AI_RISK_METHOD.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AI_RISK_METHOD.md), [SoA.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/SoA.json), [AIA-001-SUPELA-GATEWAY.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md) |

---

## Phase 2 — Ouverture et collecte des preuves objectives

| Domaine vérifié | Vérification exécutable | Attendu fail-closed |
|---|---|---|
| **A. Gouvernance & rôles (`5.1`, `5.3`)** | Contrôle de [AUTHORITY_MATRIX.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AUTHORITY_MATRIX.json) et [GOVERNANCE_APPROVAL_RECORD.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/GOVERNANCE_APPROVAL_RECORD.json) | `AI_ROLE_FORBIDDEN` sur `human:ratify` ; signature humaine vérifiée (`verify-approval`) |
| **B. Risques & impacts (`6.1.1`..`6.1.4`, `8.4`)** | Revue de [AI_RISK_REGISTER.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AI_RISK_REGISTER.jsonl), [RISK_TREATMENT.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/RISK_TREATMENT.json), `AIA-001` | Scores résiduels bornés ; procédure d'arrêt d'urgence ($\Pi_0$ / `SUSPENDUE`) |
| **C. Exécution & traçabilité (`8.1`..`8.3`, `9.1`)** | `python -m unittest discover -s . -p "test_*.py" -v` + `run_break_02.py` + `run_sidecar_benchmark.py` | `BREAK-01..05` PASS, `chain_valid=true`, `signatures_valid=true`, `split_brain_detected=false` |
| **D. Intégrité du lot & réseau (`7.5`)** | `python seal_aims_manifest.py --verify` + `python audit_integrity_gate.py` + `GET /audit/integrity` | `manifest_ok=true`, zéro altération SHA-256, verdict fail-closed cohérent |
| **E. Compétences & sensibilisation (`7.2`, `7.3`)** | Inspection de [COMPETENCE_REGISTER.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/COMPETENCE_REGISTER.json) et [AWARENESS_LOG.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AWARENESS_LOG.jsonl) | Justificatifs humains réels saisis (aucune attestation simulée) |

---

## Phases 3 à 5 — Évaluation, rapport, clôture et suivi (`10.1`, `10.2`)

1. **Qualification honnête :** vérifier dans [audit_register.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/audit_register.jsonl) l'absence totale de `COMPLIANT` et la cohérence des statuts `OPEN` (`AUD-5.1`, `AUD-7.2`, `AUD-9.2`, `AUD-9.3`) tant que les actions humaines ne sont pas réalisées.
2. **Rapport d'audit (`9.2`) :** rapport indépendant signé par l'auditeur qualifié.
3. **Actions correctives (`10.2`) :** consignation des constats et retests reproductibles dans [CORRECTIVE_ACTION_LOG.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/CORRECTIVE_ACTION_LOG.jsonl).
4. **Porte d'intégrité réseau finale :** `python audit_integrity_gate.py --strict-production` ne retourne `0` (`READY_FOR_NETWORK_PROMOTION`) que lorsque **tous** les contrôles techniques **et** les 4 portes humaines sont validés.
