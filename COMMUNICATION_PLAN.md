# Plan de Communication AIMS — Projet Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — NON RATIFIÉ PAR LA DIRECTION`  
> **Clause de référence :** ISO/IEC 42001:2023 — Clause 7.4 (*Communication*)  
> **Avertissement normatif :** Ce plan définit les canaux et déclencheurs de communication internes et externes. Il ne vaut pas approbation formelle.

---

| Sujet à communiquer | Quand | À qui (cible) | Comment (support / format) | Qui communique |
|---|---|---|---|---|
| **Politique IA & Périmètre (`AI_POLICY.md`, `AIMS_SCOPE.md`)** | À l'approbation initiale et à chaque révision (`6.3`) | Direction, opérateurs locaux, développeurs | Dépôt versionné + manifeste `MANIFEST_AIMS.sha256.json` | Direction / Opérateur local |
| **Refus fail-closed (`AUTHORITY_ORIGIN_BREACH`, `PKI_VALIDATION_ERROR`)** | En temps réel à chaque rejet | Système appelant, opérateur local | Réponse HTTP structurée (`403`/`409`) + événement signé JSONL/WAL | Moteur `supela_sidecar.py` / `supela_auth_engine.py` |
| **Rétraction dynamique (`AUTHORITY_RETRACTED` / CRL)** | Immédiatement dès révocation ou dégradation d'une preuve | Opérateur local, propriétaire décisionnel, systèmes aval | Événement `AUTHORITY_RETRACTED` + journal SQLite WAL + alerte réévaluation | `SupelaAuthorityEngine` / Opérateur |
| **Résultats d'audit interne & écarts (`audit_register.jsonl`)** | À chaque cycle d'audit (`9.2`) et revue de direction (`9.3`) | Direction, auditeur indépendant | `audit_register.jsonl`, `MANIFEST_AIMS.sha256.json`, rapport d'audit | Auditeur indépendant / Opérateur |
| **Statut normatif honnête envers tiers** | Sur toute communication externe ou documentation | Parties intéressées externes, utilisateurs | Mention explicite : *contrôles techniques candidats exécutés localement, sans revendication de certification ISO* | Direction (`Jean-François Gadbois`) |
