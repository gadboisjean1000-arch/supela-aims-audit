# Périmètre du Système de Management de l'IA (AIMS) — Projet Supela

> **Statut documentaire :** `DRAFT / CANDIDAT — NON APPROUVÉ PAR LA DIRECTION`  
> **Clause de référence :** ISO/IEC 42001:2023 — Clause 4.3 (*Déterminer le périmètre du système de management de l'IA*)  
> **Avertissement normatif :** Ce document définit la frontière falsifiable candidate du périmètre audité. Il ne constitue **ni** une déclaration de conformité à ISO/IEC 42001:2023 **ni** une certification externe.

---

## 1. Identification documentaire

| Champ | Valeur |
|---|---|
| **Identifiant** | `SUPELA-AIMS-SCOPE-001` |
| **Version** | `0.6.2-draft` |
| **Statut** | `CANDIDAT / NON RATIFIÉ` |
| **Auteur / Propriétaire** | Jean-François Gadbois / Projet Supela |
| **Date d'établissement** | `2026-12-01` |
| **Référentiel cible** | ISO/IEC 42001:2023 (Clause 4.3), en articulation avec `SUPELA-Ω-NOR-007` (DIS non ratifié), `SUPELA-AUTH-01` et `SUPELA-AUTH-02` |
| **Emplacement** | Racine de ce dépôt (`AIMS_SCOPE.md`) |

---

## 2. Objet et finalité du périmètre

Avant d'évaluer si Supela satisfait ou non une exigence d'audit, la question doit être rendue **falsifiable** : quels modules exécutables, quelles décisions, quels acteurs (humains et IA), quels environnements et quelles frontières sont effectivement soumis à vérification.

Le présent périmètre délimite l'unité d'audit locale `supela_aims_audit` et ses interfaces documentées sur le poste de développement local, afin que chaque statut (`OPEN`, `PARTIAL`, `EVIDENCED`, `NONCONFORMITY`, `NOT_APPLICABLE`, `CLOSED`) dans le registre d'audit corresponde à des preuves vérifiables localement et non à des affirmations globales.

---

## 3. Systèmes et composants IN-SCOPE (périmètre technique local)

### 3.1 Noyau audité directement dans `supela_aims_audit/`

| Composant | Rôle dans le périmètre | Statut technique |
|---|---|---|
| `supela_auth_engine.py`, `supela_p256.py`, `supela_pki.py` | Moteur fail-closed `SUPELA-AUTH-01`/`02` avec verrouillage `RLock`, signatures ECDSA NIST P-256 (RFC 6979, low-S), PKI 3 niveaux (`ROOT->RUNTIME->EPHEMERAL`) et CRL anti-rollback | Exécutable (Python 3 stdlib, `0$ PMU`) |
| `test_break_01.py`, `test_break_02.py`, `test_break_03.py`, `test_break_04.py`, `test_break_05_network_integrity.py`, `run_break_02.py` | Suites adversariales `BREAK-01`..`BREAK-05` (non-amplification, rétraction dynamique, ECDSA P-256, PKI/CRL, porte d'intégrité réseau) | Exécutable localement |
| `break_02_events.jsonl` | Journal d'événements append-only signé ECDSA P-256 généré par `run_break_02.py` | Sortie de run, hors manifeste (clés éphémères) |
| `supela_sidecar.py`, `audit_integrity_gate.py`, `test_sidecar.py`, `run_sidecar_benchmark.py`, `sidecar_benchmark_report.json` | Sidecar HTTP loopback (`127.0.0.1`), SQLite WAL sérialisé, routes `/proofs/signed`, `/pki/crl`, `/verify-event`, `/audit/integrity` et porte d'intégrité réseau fail-closed | Exécutable ; le rapport de banc est hors manifeste |
| `AIMS_PROCESS_MAP.json`, `AI_POLICY.md`, `AI_RISK_METHOD.md`, `AI_RISK_REGISTER.jsonl`, `SoA.json`, `RISK_TREATMENT.json`, `AI_OBJECTIVES.json`, `AIMS_RESOURCES.json`, `COMMUNICATION_PLAN.md`, `AI_IMPACT_ASSESSMENTS/`, `CORRECTIVE_ACTION_LOG.jsonl` | Corpus documentaire et registres AIMS ISO/IEC 42001 complets (clauses `4.4`, `5.2`, `6.1.1`..`6.2`, `7.1`, `7.4`, `8.4`, `10.1`, `10.2`) | Brouillons candidats non ratifiés |
| `GOVERNANCE_APPROVAL_RECORD.json`, `COMPETENCE_REGISTER.json`, `AWARENESS_LOG.jsonl`, `INTERNAL_AUDIT_PROGRAM.md`, `ISO19011_AUDIT_CHECKLIST.md`, `AUDIT_MANDATE_RFP_9_2.md`, `sign_governance_cli.py`, `test_sign_governance_cli.py` | Supports signables, checklist ISO 19011, CLI humaine locale (`0$ PMU`, clés privées stockées hors dépôt) et mandat d'audit indépendant (`5.1`, `7.2`, `7.3`, `9.2`, `9.3`) | En attente d'action humaine |
| `README.md` | Point d'entrée documentaire et commandes reproductibles | Documentation locale |
| `generate_audit_register.py`, `audit_register.jsonl`, `test_audit_register.py` | Générateur, registre d'audit ISO/IEC 42001 (clauses 4.1 à 10.2) et validateur automatique | Exécutable / Artefact d'audit |
| `AIMS_CONTEXT.md`, `INTERESTED_PARTIES.json`, `AUTHORITY_MATRIX.json` | Pièces P0 de frontière organisationnelle : contexte (`4.1`), parties intéressées (`4.2`), matrice d'autorités (`5.3`) | Brouillons candidats non ratifiés |
| `seal_aims_manifest.py`, `MANIFEST_AIMS.sha256.json` | Scellement et vérification SHA-256 du lot complet (`bundle_sha256` et empreintes par fichier) | Exécutable / Manifeste scellé |

### 3.2 Interfaces de référence locales (périmètres distincts sur le même poste)

Les ensembles suivants sont des périmètres voisins sur le poste de développement. Ils servent de contexte technique sans être fusionnés dans ce dépôt :

- `supela_cto_kernel/` (`v1.12.0`) : noyau d'exécution et de preuve vérifié séparément (`run_cto_audit.py`, `verify_all_supela.py`).
- `supela_paquet/supela/` : sonde réseau fail-closed (`CAPACITÉ ≠ PERMISSION`, `supela.py`, `supela_authority.py`), soumise à sa propre contrainte CI (`<= 100` lignes/module) et non modifiée par ce lot.
- `supela_windows_boot/` : amorçage et durcissement local Windows (`MANIFEST_BOOT`).
- `supela_gouvernance/` : règles de séparation et provenance `Espace A / B / C` (`RAPPORT_PROVENANCE_ABC.md`, `CHECKLIST_INTEGRATION_COWORK.md`).

---

## 4. Rôles, acteurs et frontière IA / Humain

### 4.1 Rôle organisationnel de Supela

Supela agit dans ce périmètre comme **concepteur et opérateur d'un cadre technique de contrôle d'autorité épistémique et d'exécution fail-closed** (couche de gouvernance et de vérification). Supela n'est **pas** fournisseur d'un modèle d'IA générative de fondation dans ce périmètre.

### 4.2 Séparation stricte des autorités

| Catégorie d'acteur | Rôle permis dans le périmètre | Limite stricte (fail-closed) |
|---|---|---|
| **Systèmes / Agents IA encadrés** | Produire des propositions (`PROPOSEE`), collecter des signaux ou exécuter des tâches dans un périmètre autorisé | Ne peuvent **jamais** s'auto-ratifier, contourner l'absence de preuve requise, ni exercer la revue de direction ou l'arbitrage humain final |
| **Moteur Supela (`SupelaAuthorityEngine`)** | Calculer l'autorité soutenue $A^*(C,t)$, bloquer toute transition illicite (`INVALID_STATE_TRANSITION`) ou amplification (`AUTHORITY_ORIGIN_BREACH`), rétracter vers `SUSPENDUE` (`AUTHORITY_RETRACTED`) | Refuse par défaut en cas d'information manquante ou invalide ; ne fabrique jamais d'autorité |
| **Autorité humaine / Direction** | Définir les politiques, approuver le périmètre, prononcer une ratification humaine (`RATIFIEE`) lorsque soutenue par des preuves admissibles, conduire la revue de direction (`9.3`) | Soumise aux mêmes invariants techniques de preuve dans le moteur (`AUTH-01`/`AUTH-02`) |
| **Auditeur interne / externe** | Examiner `AIMS_SCOPE.md`, `audit_register.jsonl`, `break_02_events.jsonl` et ré-exécuter les bancs `BREAK-*` | Aucun droit de réécriture de l'historique append-only |

### 4.3 Parties intéressées identifiées (lien Clause 4.2)

- **Propriétaire / Direction du projet Supela** : gouvernance, arbitrage et approbation formelle (à formaliser en P0).
- **Opérateurs et développeurs locaux** : exécution des scripts, maintenance des tests adversariaux et contrôle documentaire.
- **Systèmes d'IA assistés / orchestrés** : consommateurs ou producteurs de propositions soumis au contrôle d'autorité.
- **Auditeurs / évaluateurs** : vérification indépendante de la traçabilité et des preuves exécutables.

---

## 5. Décisions et flux couverts

Le périmètre couvre exclusivement le cycle de vie décisionnel modélisé par `SUPELA-AUTH-01` et `SUPELA-AUTH-02` :

1. **Graphe de transitions d'états :**
   - `PROPOSEE -> EVALUEE`
   - `EVALUEE -> BLOQUEE | AUTORISEE | REFUTEE`
   - `BLOQUEE -> EVALUEE | REFUTEE`
   - `AUTORISEE -> RATIFIEE | BLOQUEE | SUSPENDUE | REFUTEE`
   - `RATIFIEE -> BLOQUEE | SUSPENDUE | REFUTEE`
   - `SUSPENDUE -> EVALUEE | REFUTEE`
   - `REFUTEE` : état terminal (toute réouverture exige la création d'une nouvelle proposition portant `supersedes_id`, sans effacement de la réfutation historique).
2. **Contrôle à l'entrée (`AUTH-01`) :** toute transition vers `AUTORISEE` ou `RATIFIEE` exige au moins une preuve requise liée au sujet, admissible, et satisfaisant $A(C) \le \min_{p \in P_{\text{req}}(C)} A(p)$ avec $A(C) > \text{AUCUNE}$.
3. **Recalcul et rétraction dans le temps (`AUTH-02`) :** toute dégradation, révocation ou disparition d'une preuve requise entraîne le recalcul du cône de dépendance ; si $A(C, t+1) > A^*(C, t+1)$ ou si la fondation devient inadmissible/absente, la conclusion passe en `SUSPENDUE` avec émission d'un événement `AUTHORITY_RETRACTED` tout en conservant l'événement historique initial (`AUTHORITY_GRANTED`).
4. **Refus de substitution non liée et de conservation silencieuse :** toute tentative de substituer une preuve non liée au sujet ou de conserver une autorité devenue injustifiable lève `AUTHORITY_ORIGIN_BREACH` et consigne l'événement correspondant.

---

## 6. Environnements et frontières techniques

- **Environnement d'exécution couvert :** poste Windows local (`Python 3.15.2` observé, compatible `Python 3.10+`), bibliothèque standard uniquement (`0$ PMU`, aucune dépendance payante ni appel réseau sortant).
- **Persistance couverte dans le lot scellé :** fichiers UTF-8 de sources et de registres repris par `MANIFEST_AIMS.sha256.json`, et base SQLite locale en mode `WAL` (`supela_sidecar.py`, non versionnée). `break_02_events.jsonl` et `sidecar_benchmark_report.json` sont des sorties de run non reproductibles : elles restent dans le dépôt pour contrôle d'invariants, hors manifeste.
- **Frontière réseau :** exposition strictement bornée au loopback local `127.0.0.1` via `supela_sidecar.py` (toute adresse non loopback est refusée en fail-closed) ; les appels réseau sortants relèvent de `supela_paquet/` (hors modification dans ce lot).

---

## 7. Exclusions explicites (OUT-OF-SCOPE)

Les éléments suivants sont **explicitement exclus** du présent périmètre audité, avec justification :

1. **Artefacts externes dans OneDrive / Microsoft 365 / Cowork (`Espace C`)** : exclus tant qu'ils n'ont pas suivi la procédure complète de quarantaine, calcul SHA-256 et ré-exécution locale définie dans `supela_gouvernance/CHECKLIST_INTEGRATION_COWORK.md`.
2. **Dépôts historiques gelés (`supela_access_certified` RC1..RC4, `supela_access_rc5`)** : exclus afin de préserver leurs gels et empreintes existants sans mélange d'espace.
3. **Modèles de fondation et services LLM tiers (OpenAI, Anthropic, Google, Microsoft, etc.)** : l'entraînement, l'hébergement, la disponibilité et la sécurité interne de ces fournisseurs sont hors du contrôle organisationnel de ce périmètre.
4. **Infrastructure HSM matériel et mTLS de production** : `supela_p256.py` et `supela_pki.py` fournissent désormais des signatures ECDSA NIST P-256, une PKI locale à 3 niveaux (`ROOT -> RUNTIME -> EPHEMERAL`) et une CRL anti-rollback avec révocation automatique `AUTH-02`, mais sans raccordement à un HSM matériel externe ni terminaison mTLS d'entreprise.
5. **Déploiement multi-nœuds distribué, PostgreSQL et interfaces Web/HTML** : `supela_sidecar.py` fonctionne en mono-nœud loopback avec SQLite WAL ; aucun cluster multi-nœuds ni PostgreSQL n'est déployé dans `supela_aims_audit/`.
6. **Certification ISO/IEC 42001 ou conformité juridique/réglementaire** : aucune revendication de certification ou de conformité légale n'est couverte.

---

## 8. Critères de falsifiabilité et déclencheurs de révision

### 8.1 Conditions rendant le périmètre invalide ou obsolète

Le présent périmètre doit être considéré comme **non à jour** (et déclencher une révision selon la clause `6.3`) dès que l'un des événements suivants survient :
- ajout, suppression ou modification d'un module exécutable dans `supela_aims_audit/` ;
- intégration d'un artefact provenant de `Espace C` (OneDrive/Cowork) ou d'un autre espace local ;
- modification des états décisionnels, des niveaux `AuthorityLevel` ou des règles `AUTH-01` / `AUTH-02` ;
- activation de signatures cryptographiques ou d'un stockage externe/réseau ;
- changement des rôles humains/IA ou de la structure de gouvernance.

### 8.2 Écarts connus liés à ce périmètre (renvoi au registre `audit_register.jsonl`)

La rédaction complète du corpus documentaire et technique (`AIMS_SCOPE.md` `0.4.0-draft`, pièces P0/P1/P2-P4, PKI 3 niveaux `supela_pki.py`, `BREAK-01`..`BREAK-04`, sidecar WAL `supela_sidecar.py`) place 23 clauses à `PARTIAL`. Les **4 clauses humaines/organisationnelles** suivantes demeurent strictement **`OPEN`** jusqu'à action humaine réelle et vérifiable :
- **`AUD-5.1` (Engagement de la direction) & `AUD-9.3` (Revue de direction) :** signature humaine attendue dans `GOVERNANCE_APPROVAL_RECORD.json`.
- **`AUD-7.2` (Compétences) :** saisie des preuves humaines de compétence et formation dans `COMPETENCE_REGISTER.json`.
- **`AUD-9.2` (Audit interne indépendant) :** exécution et signature du programme `INTERNAL_AUDIT_PROGRAM.md` par un auditeur indépendant.
