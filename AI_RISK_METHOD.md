# Méthode d'Appréciation des Risques IA — Projet Supela (Passerelle d'Agents IA)

> **Statut documentaire :** `DRAFT / CANDIDAT — NON RATIFIÉ PAR LA DIRECTION`  
> **Clause de référence :** ISO/IEC 42001:2023 — Clauses 6.1.1, 6.1.2 et 8.2  
> **Avertissement normatif :** Ce document formalise une méthode candidate d'évaluation des risques pour le périmètre `supela_aims_audit`. Il ne constitue **ni** une certification ISO/IEC 42001 **ni** une approbation finale de la direction.

---

## 1. Identification et périmètre d'application

| Champ | Valeur |
|---|---|
| **Identifiant** | `SUPELA-AIMS-RISK-METHOD-001` |
| **Version** | `0.1.0-draft` |
| **Statut** | `CANDIDAT / NON RATIFIÉ` |
| **Secteur cible prioritaire** | Passerelle d'agents IA / Gouvernance technique d'exécution |
| **Périmètre rattaché** | [AIMS_SCOPE.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AIMS_SCOPE.md) |

---

## 2. Catégories de risques propres au cycle de vie IA dans Supela

1. **Amplification silencieuse d'autorité (`AUTH-01`) :** une conclusion issue d'un agent IA ou d'un opérateur obtient une autorité supérieure à sa preuve requise la plus faible ($\min A(P_{\text{req}})$).
2. **Rétention silencieuse d'autorité après perte de fondement (`AUTH-02`) :** une décision historiquement ratifiée reste active alors qu'une preuve requise a été dégradée, révoquée ou supprimée.
3. **Falsification, altération ou substitution de clé sur les preuves/événements (`ECDSA P-256`) :** tentative d'usurpation de provenance ou de modification post-émission d'un événement du journal.
4. **Concurrence, bifurcation causale (*split-brain*) et contention réseau (`Sidecar HTTP / SQLite WAL`) :** perte d'ordonnancement linéaire `previous_event_id` sous appels concurrents.
5. **Hallucination, collusion ou dérive de modèles LLM tiers (hors périmètre souverain) :** propositions fausses ou biaisées soumises par des agents externes non souverains.
6. **Impact humain, éthique ou opérationnel non évalué :** exposition d'utilisateurs ou de systèmes tiers à des décisions automatisées sans évaluation d'impact (`AIA`) ni mécanisme d'arrêt d'urgence.

---

## 3. Matrice de criticité (5 × 5) et facteur d'autonomie agentique

### 3.1 Échelles de base

| Score | Probabilité ($P$) | Gravité ($G$) |
|---|---|---|
| **1** | Rare (improbable dans le cycle courant) | Négligeable (aucun impact décisionnel ou sécurité) |
| **2** | Peu probable (condition spécifique requise) | Mineure (gêne locale sans contournement d'autorité) |
| **3** | Modérée (possible en exploitation normale) | Modérée (suspension ou erreur localisée rattrapable) |
| **4** | Élevée (probable sans contrôle technique dédié) | Majeure (décision non fondée, rupture de traçabilité) |
| **5** | Quasi certaine (vecteur trivial sans garde) | Critique (action irréversible, perte de souveraineté humaine ou fuite/altération grave) |

### 3.2 Score brut et facteur d'autonomie agentique ($F_{\text{auto}}$)

- **Rôle purement consultatif (proposition `PROPOSEE` uniquement, validation humaine obligatoire) :** $F_{\text{auto}} = 1.0$.
- **Exécution encadrée sous passerelle fail-closed (`AUTORISEE` bornée par `AUTH-01`/`AUTH-02`) :** $F_{\text{auto}} = 1.25$.
- **Action autonome sans garde ou capacité réseau non filtrée :** $F_{\text{auto}} = 1.5$ (interdite par défaut dans Supela).

$$\text{Score de risque} = \min\big(25,\ \text{round}(P \times G \times F_{\text{auto}})\big)$$

---

## 4. Critères d'acceptation et seuils de décision

| Plage de score résiduel | Niveau | Décision normative Supela |
|---|---|---|
| **1 – 5** | `FAIBLE` | Acceptable sous surveillance périodique et journalisation append-only |
| **6 – 12** | `MODÉRÉ` | Mitigation obligatoire dans `RISK_TREATMENT.json` et vérification par test `BREAK-*` |
| **13 – 25** | `ÉLEVÉ / CRITIQUE` | **Blocage fail-closed ($\Pi_0$ / `BLOQUEE`)** : déploiement interdit tant que le score résiduel n'est pas ramené $\le 12$ et approuvé par l'autorité humaine |

---

## 5. Déclencheurs de réévaluation (Clause 8.2)

Toute appréciation des risques doit être réexécutée :
- avant toute mise en production réseau ou changement de périmètre (`AIMS_SCOPE.md`) ;
- lors d'un échec sur `BREAK-01`, `BREAK-02`, `BREAK-03` ou d'un événement `AUTHORITY_ORIGIN_BREACH` répété ;
- lors de l'ajout d'un nouvel agent IA, modèle tiers ou connecteur réseau ;
- au minimum selon la fréquence définie lors de la future revue de direction (`9.3`).
