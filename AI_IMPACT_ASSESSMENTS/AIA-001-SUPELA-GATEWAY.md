# Évaluation d'Impact Algorithmique AIA-001 — Passerelle d'Agents IA Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — NON RATIFIÉ PAR LA DIRECTION`  
> **Clauses de référence :** ISO/IEC 42001:2023 — Clauses 6.1.4 & 8.4 (`A.5.2`, `A.5.3`, `A.5.4`)  
> **Avertissement normatif :** Cette évaluation couvre le composant technique local `supela_aims_audit` en tant que prototype candidat de passerelle d'agents IA. Elle ne vaut ni homologation sectorielle ni revue de direction approuvée.

---

## 1. Identification du système évalué

| Champ | Valeur |
|---|---|
| **ID de l'évaluation** | `AIA-001` |
| **Système évalué** | Passerelle d'autorité Supela (`supela_auth_engine.py`, `supela_p256.py`, `supela_sidecar.py`) |
| **Version cible** | `0.3.0-draft` |
| **Secteur prioritaire** | Passerelle d'agents IA / Gouvernance technique d'exécution |
| **Responsable désigné** | Jean-François Gadbois (à ratifier formellement en P0) |
| **Date** | `2026-12-01` |

---

## 2. Finalité, contexte d'usage et frontière humain / IA

- **Finalité :** contrôler en mode *fail-closed* si une proposition ou conclusion soumise dans un flux assisté par IA dispose des preuves admissibles suffisantes pour être `AUTORISEE` ou `RATIFIEE`, et rétracter cette autorité (`SUSPENDUE`) dès qu'une preuve fondatrice est dégradée, révoquée ou supprimée.
- **Rôle strict de l'IA :** les agents IA peuvent soumettre des propositions (`PROPOSEE`) mais ne disposent d'aucun droit de ratification finale (`can_ratify = false` dans [AUTHORITY_MATRIX.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AUTHORITY_MATRIX.json)).
- **Environnement actuel :** exécution locale `127.0.0.1` (Python stdlib + SQLite WAL, `0$ PMU`).

---

## 3. Parties et systèmes affectés

- **Systèmes en aval :** API, webhooks ou workflows d'entreprise éventuellement reliés à la passerelle en production future.
- **Opérateurs et utilisateurs finaux :** personnes dépendant des décisions autorisées ou bloquées par la passerelle.
- **Auditeurs :** utilisateurs des journaux append-only signés ECDSA P-256.

---

## 4. Analyse des impacts potentiels

1. **Impact d'un faux négatif (autorisation injustifiée) :**
   - *Risque :* exécution d'une action réseau ou validation d'une conclusion sans fondement probant.
   - *Gravité estimée :* Élevée (selon la criticité du système aval).
   - *Contrôle Supela :* `AUTH-01` ($A(C) \le \min A(P_{\text{req}})$), `AUTH-02` (rétraction vers `SUSPENDUE`), signatures ECDSA P-256 (`BREAK-03`), sérialisation SQLite WAL contre le *split-brain*.
2. **Impact d'un faux positif (blocage ou suspension conservatrice) :**
   - *Risque :* interruption temporaire d'un service ou refus d'une action légitime lorsqu'une preuve expire ou devient indisponible.
   - *Gravité estimée :* Modérée (disponibilité dégradée, préférable à une action non autorisée en mode *fail-closed*).
   - *Mesure :* restitution explicite du code motif (`AUTHORITY_ORIGIN_BREACH`, `PROOF_MISSING`, `SUSPENDUE`) permettant une réévaluation humaine rapide (`SUSPENDUE -> EVALUEE -> AUTORISEE -> RATIFIEE`).
3. **Biais et opacité des modèles IA amont :**
   - *Limite reconnue :* Supela vérifie l'admissibilité formelle, la provenance signée et la non-amplification des preuves, mais **ne détecte pas à lui seul un biais statistique interne** d'un LLM externe.
   - *Mesure requise avant production :* associer à chaque type de preuve critique des critères humains de qualité et d'évaluation sectorielle.

---

## 5. Explicabilité, réversibilité et arrêt d'urgence (*Kill-Switch*)

- **Explicabilité déterministe :** chaque transition, refus ou rétraction produit un événement JSONL structuré contenant `previous_state`, `new_state`, `previous_authority`, `recomputed_authority`, `trigger`, `required_proofs`, `invariant`, `reason` et `provenance`.
- **Non-effacement historique :** la rétraction (`AUTHORITY_RETRACTED`) ou la réfutation (`REFUTEE`) ne réécrit jamais l'événement historique antérieur (`AUTHORITY_GRANTED`).
- **Procédure d'arrêt d'urgence ($\Pi_0$ / rétraction immédiate) :**
  1. Arrêt immédiat du sidecar HTTP loopback (`SupelaSidecarServer.shutdown()`) coupant toute nouvelle autorisation réseau.
  2. Révocation d'une preuve racine (`POST /proofs/revoke` ou `engine.revoke_proof(...)`) basculant automatiquement l'ensemble du cône de dépendance en état `SUSPENDUE` avec autorité `AUCUNE` (`0`).
  3. Reprise uniquement après ré-enregistrement de preuves vérifiées et parcours explicite `SUSPENDUE -> EVALUEE -> AUTORISEE -> RATIFIEE`.

---

## 6. Statut et conditions avant mise en production réelle

- **Statut actuel :** `DRAFT / CANDIDAT` (exécutions techniques `BREAK-01`, `BREAK-02`, `BREAK-03` et sidecar loopback uniquement).
- **Écarts ouverts bloquants pour une homologation complète :**
  - approbation formelle par la direction (`AUD-5.1`, `AUD-9.3`) ;
  - gestion matérielle/entreprise des clés ECDSA (HSM / PKI organisationnelle) ;
  - audit interne indépendant (`AUD-9.2`) et registre des compétences (`AUD-7.2`).
