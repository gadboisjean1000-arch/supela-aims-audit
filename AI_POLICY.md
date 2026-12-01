# Politique relative à l'Intelligence Artificielle — Projet Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — NON RATIFIÉ PAR LA DIRECTION`  
> **Clause de référence :** ISO/IEC 42001:2023 — Clause 5.2 (*Établissement de la politique relative à l'IA*)  
> **Avertissement normatif :** Ce document exprime la politique candidate soumise à l'approbation humaine dans `GOVERNANCE_APPROVAL_RECORD.json`. Il ne constitue pas une déclaration de conformité ISO/IEC 42001:2023.

---

## 1. Objet

La présente politique encadre la conception, l'exploitation locale et la gouvernance de la passerelle d'autorité **Supela** (`supela_aims_audit`). Elle s'applique à tous les opérateurs, développeurs, auditeurs et systèmes/agents d'IA interagissant avec le moteur.

## 2. Principes directeurs obligatoires

1. **Séparation stricte (`Source ≠ Vérité ≠ Preuve ≠ Autorité`) :**
   - Une signature cryptographique ou l'identité d'un émetteur ne prouve jamais la vérité factuelle d'une affirmation ; elle atteste uniquement de l'intégrité et de l'origine de la déclaration.
2. **Non-amplification de l'autorité (`SUPELA-AUTH-01`) :**
   - Aucune conclusion assistée par IA ne peut recevoir une autorité supérieure à celle effectivement soutenue par sa preuve requise la plus faible ($\min A(P_{\text{req}})$). En l'absence de preuve admissible, le moteur échoue en mode fermé (*fail-closed*).
3. **Rétraction dynamique sans effacement historique (`SUPELA-AUTH-02`) :**
   - La perte, la dégradation ou la révocation d'une preuve fondatrice (y compris par liste de révocation CRL) entraîne la suspension immédiate de l'autorité dérivée (`SUSPENDUE`), sans jamais réécrire ni supprimer les événements passés.
4. **Exclusion dure des systèmes d'IA de la ratification humaine :**
   - Aucun agent ou modèle d'IA ne peut exercer la portée `human:ratify`, signer une preuve de niveau `RATIFIEE`, ni approuver un document de gouvernance.
5. **Honnêteté épistémique et transparence des écarts :**
   - Aucun livrable ne peut utiliser le statut `COMPLIANT` ni déclarer `CLOSED` une exigence organisationnelle tant que la signature humaine ou l'audit indépendant requis n'a pas été réellement produit.
6. **Séparation des espaces et scellement cryptographique :**
   - Tout artefact externe (`Espace C` / OneDrive / Cowork) reste hors périmètre tant qu'il n'est pas vérifié par quarantaine, SHA-256 et ré-exécution locale.

## 3. Engagements et révision

- **Engagement de satisfaction des exigences applicables :** traitement priorisé des écarts recensés dans [audit_register.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/audit_register.jsonl).
- **Engagement d'amélioration continue :** toute non-conformité ou faiblesse détectée donne lieu à un nouveau vecteur adversarial (`BREAK-*`) consigné dans [CORRECTIVE_ACTION_LOG.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/CORRECTIVE_ACTION_LOG.jsonl).
- **Communication et revue :** cette politique doit être communiquée selon [COMMUNICATION_PLAN.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/COMMUNICATION_PLAN.md) et approuvée/révisée lors de la revue de direction (`9.3`).
