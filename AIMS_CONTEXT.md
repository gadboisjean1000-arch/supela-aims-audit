# Contexte et Objectifs du Système de Management de l'IA (AIMS) — Projet Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — NON RATIFIÉ PAR LA DIRECTION`  
> **Clause de référence :** ISO/IEC 42001:2023 — Clause 4.1 (*Comprendre l'organisation et son contexte*)  
> **Avertissement normatif :** Ce document formalise les enjeux internes, externes et les objectifs techniques du paquet d'audit local `supela_aims_audit`. Il ne constitue **ni** une déclaration de conformité à ISO/IEC 42001:2023 **ni** une certification externe.

---

## 1. Identification documentaire

| Champ | Valeur |
|---|---|
| **Identifiant** | `SUPELA-AIMS-CONTEXT-001` |
| **Version** | `0.1.0-draft` |
| **Statut** | `CANDIDAT / NON RATIFIÉ` |
| **Auteur / Propriétaire** | Jean-François Gadbois / Projet Supela |
| **Date d'établissement** | `2026-12-01` |
| **Périmètre rattaché** | [AIMS_SCOPE.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AIMS_SCOPE.md) (`SUPELA-AIMS-SCOPE-001`) |

---

## 2. Rôle organisationnel dans le cycle de vie de l'IA

Dans le périmètre `supela_aims_audit`, Supela opère comme **concepteur et opérateur d'une couche technique de gouvernance épistémique et d'exécution fail-closed** :

- **Ce que Supela est ici :** un moteur de contrôle d'autorité (`SUPELA-AUTH-01` et `SUPELA-AUTH-02`), accompagné de suites adversariales (`BREAK-01`, `BREAK-02`) et d'un registre d'audit traçable (`audit_register.jsonl`).
- **Ce que Supela n'est pas ici :** un fournisseur ou entraîneur de modèles de fondation (LLM tiers), ni un organisme certifié ISO/IEC 42001.

---

## 3. Enjeux internes

1. **Architecture `0$ PMU` et bibliothèque standard uniquement :**
   - Exigence d'exécution locale reproductible sous Python 3 sans dépendance tierce ni accès réseau obligatoire pour les preuves normatives.
2. **Séparation stricte des espaces `A / B / C` :**
   - Interdiction de fusion silencieuse entre les dépôts locaux scellés (`supela_cto_kernel`, `supela_paquet`, `supela_windows_boot`, `supela_access_*`), l'espace d'audit isolé (`supela_aims_audit`) et les artefacts externes OneDrive / Cowork (`Espace C`).
3. **Discipline `BREAK -> BUILD` :**
   - Chaque règle normative candidate (`AUTH-01`, `AUTH-02`) doit être confrontée à un banc adversarial exécutable (`BREAK-01`, `BREAK-02`) avant toute promotion expérimentale.
4. **Maturité organisationnelle en construction :**
   - Les mécanismes techniques d'exécution et de journalisation append-only existent localement, mais les processus organisationnels formels (ratification de direction `5.1`, évaluation d'impacts `6.1.4`/`8.4`, registre de compétences `7.2`, audit indépendant `9.2`, revue de direction `9.3`) restent ouverts (`OPEN`).
5. **Limites cryptographiques assumées du module local :**
   - Dans la version candidate actuelle de `supela_auth_engine.py`, le champ `signature` des événements `AUTH-02` reste explicitement `null` ; l'intégrité locale du lot repose sur le scellement SHA-256 (`MANIFEST_AIMS.sha256.json`) et le chaînage `previous_event_id`.

---

## 4. Enjeux externes

1. **Référentiel ISO/IEC 42001:2023 et attentes de gouvernance IA :**
   - Besoin de relier des garanties techniques locales (non-amplification, rétraction d'autorité, traçabilité) aux exigences organisationnelles auditées (clauses 4 à 10) sans sur-qualifier un résultat de test local en conformité globale.
2. **Usage de systèmes et agents d'IA externes comme producteurs non souverains :**
   - Les modèles tiers peuvent générer des propositions ou analyses, mais restent exposés à l'hallucination, à la dérive de contexte ou à la collusion ; ils sont traités comme des producteurs sans autorité de ratification.
3. **Risque d'amplification silencieuse et de perte de fondation probante :**
   - Sans rétraction dynamique (`AUTH-02`), une décision historiquement ratifiée risque de conserver son autorité alors même qu'une preuve sous-jacente a été révoquée, dégradée ou retirée.
4. **Hétérogénéité documentaire hors bac à sable (`Espace C`) :**
   - Les documents externes hébergés dans Microsoft 365 / OneDrive ne peuvent valoir preuves locales sans passage par quarantaine, SHA-256 et ré-exécution.

---

## 5. Objectifs du paquet d'audit (`supela_aims_audit`)

1. **Rendre la frontière d'audit falsifiable** via `AIMS_SCOPE.md`, `AIMS_CONTEXT.md`, `INTERESTED_PARTIES.json` et `AUTHORITY_MATRIX.json` (lot **P0**).
2. **Vérifier mécaniquement `AUTH-01` et `AUTH-02`** par exécution locale reproductible de `BREAK-01` et `BREAK-02`.
3. **Maintenir une trace honnête des écarts** dans `audit_register.jsonl` en distinguant strictement `PARTIAL` et `OPEN` et en interdisant le statut `COMPLIANT`.
4. **Sceller l'intégrité du lot** via `seal_aims_manifest.py` et `MANIFEST_AIMS.sha256.json`.

---

## 6. Critères de révision

Ce contexte doit être réexaminé et versionné sans effacement antérieur en cas de :
- ratification formelle ou rejet par la direction (`5.1` / `9.3`) ;
- intégration d'artefacts externes (`Espace C`) ou connexion au noyau `supela_cto_kernel` ;
- ajout de signatures cryptographiques sur les événements `AUTH-02` ;
- évolution majeure des exigences réglementaires ou normatives applicables.
