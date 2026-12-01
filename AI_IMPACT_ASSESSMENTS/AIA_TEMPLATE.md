# Gabarit d'Évaluation d'Impact Algorithmique / IA (AIA) — Supela

> **Statut du gabarit :** `DRAFT / CANDIDAT — NON RATIFIÉ`  
> **Clauses ISO/IEC 42001:2023 :** 6.1.4 (*Définir un processus d'évaluation des impacts*) et 8.4 (*Exécuter les évaluations d'impact*)  
> **Contrôles Annexe A :** `A.5.2`, `A.5.3`, `A.5.4`

---

## 1. Identification du système évalué
- **ID de l'évaluation :** `AIA-XXX`
- **Système / Module :**
- **Version / Empreinte manifeste :**
- **Responsable :**
- **Date / Déclencheur de révision :**

## 2. Finalité, contexte d'usage et rôle de l'IA
- Objectif métier / technique :
- Rôle des composants IA (producteur, classifieur, recommandation) vs humains (validation, ratification) :
- Environnement d'exécution et frontières (`IN-SCOPE` / `OUT-OF-SCOPE`) :

## 3. Parties et systèmes affectés
- Personnes ou groupes concernés :
- Systèmes techniques ou flux réseau en aval :
- Contexte d'utilisation prévu et usages raisonnablement prévisibles (ou mésusages) :

## 4. Analyse des impacts potentiels (droits, sécurité, fiabilité, transparence)
- Impacts d'un **faux positif de blocage** (refus injustifié) :
- Impacts d'un **faux négatif / amplification d'autorité** (autorisation sans preuve valide) :
- Risques de biais, d'opacité ou de dérive dans le temps :

## 5. Mesures techniques d'atténuation, explicabilité et réversibilité
- Mécanismes de contrôle (`AUTH-01`, `AUTH-02`, signatures cryptographiques) :
- Explicabilité et journalisation fournies aux personnes affectées / opérateurs :
- **Arrêt d'urgence (*kill-switch*) et repli fail-closed ($\Pi_0$ / `SUSPENDUE`) :** procédure concrète pour interrompre immédiatement l'autorité opérationnelle sans effacer l'historique :

## 6. Décision, statut d'approbation et écarts ouverts
- Statut de l'AIA (`DRAFT` / `SOUMIS A REVUE` / `APPROUVE`) :
- Actions requises avant mise en production :
