# Programme d'Audit Interne AIMS — Projet Supela

> **Statut documentaire :** `CANDIDAT / EN ATTENTE D'AUDITEUR INDÉPENDANT`  
> **Clause de référence :** ISO/IEC 42001:2023 — Clause 9.2 (*Audit interne*)  
> **Avertissement normatif :** L'existence de ce programme ne clôt pas la clause `AUD-9.2`. La clause reste `OPEN` tant qu'un auditeur indépendant n'a pas exécuté le programme et signé son rapport.

---

## 1. Critères d'indépendance et d'impartialité

- L'auditeur interne ou externe ne peut pas être :
  - l'auteur du code `supela_auth_engine.py`, `supela_p256.py`, `supela_pki.py` ou `supela_sidecar.py` ;
  - le signataire opérationnel des certificats runtime/éphémères testés ;
  - un agent ou modèle d'IA automatisé.
- Les compétences d'audit doivent être enregistrées dans [COMPETENCE_REGISTER.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/COMPETENCE_REGISTER.json) avant exécution.

## 2. Fréquence et périmètre audité

- **Périmètre exact :** défini par [AIMS_SCOPE.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AIMS_SCOPE.md) (`IN-SCOPE` uniquement).
- **Fréquence cible :** avant toute mise en production hors poste local, puis au moins annuellement ou après toute modification majeure (`6.3`).

## 3. Liste de vérification exécutable par l'auditeur

1. **Intégrité du lot scellé :**
   ```powershell
   python seal_aims_manifest.py --verify
   ```
   Vérifier `exit_code = 0`, le nombre exact de fichiers et `bundle_sha256`.
2. **Ré-exécution des 5 suites de tests (`BREAK-01..04`, sidecar et registre) :**
   ```powershell
   python -m unittest discover -s C:\Users\Group\.gemini\antigravity\scratch\supela_aims_audit -p "test_*.py" -v
   ```
3. **Contrôle du journal `BREAK-02` et du banc de charge sidecar :**
   ```powershell
   python run_break_02.py
   python run_sidecar_benchmark.py
   ```
   Vérifier `chain_valid = true`, `signatures_valid = true`, `split_brain_detected = false`.
4. **Contrôle documentaire et écarts :**
   - Vérifier la présence effective des approbations humaines dans [GOVERNANCE_APPROVAL_RECORD.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/GOVERNANCE_APPROVAL_RECORD.json) ;
   - Vérifier les preuves de compétence dans [COMPETENCE_REGISTER.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/COMPETENCE_REGISTER.json) ;
   - Vérifier que [audit_register.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/audit_register.jsonl) ne contient aucune entrée `COMPLIANT` ni clôture non prouvée.

## 4. Sortie attendue

- Un rapport d'audit indépendant daté, signé et rattaché à l'entrée `AUD-9.2`, suivi des actions correctives éventuelles dans [CORRECTIVE_ACTION_LOG.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/CORRECTIVE_ACTION_LOG.jsonl).
