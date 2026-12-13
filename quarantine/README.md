# Quarantaine

Rien n'a été supprimé. Chaque affirmation retirée de son emplacement d'origine est recopiée ici, intacte, dans un bloc `text`. L'emplacement d'origine garde un pointeur court vers la fiche.

Ce dossier n'est pas une certification, ni un audit indépendant, ni une signature. Aucune signature humaine n'a été créée. Aucune chaîne de clés n'a été inventée.

## Statuts

Les statuts sont ceux de `VERIFICATION_REPORT.md`.

- **DEMONTRE** : le fait a été revérifié sur un fichier du dépôt, par une exécution locale, ou sur le catalogue public de la norme.
- **FONCTIONNEL_NON_PROUVE** : le mécanisme tourne ou le document existe, sans que cela prouve la conformité normative ni une mesure stable.
- **FAUX** : le texte contredit le registre, le code, ou l'édition en vigueur.
- **NON_VERIFIABLE** : le dépôt et les sources publiques consultées ne permettent pas de trancher.

Une correction d'édition laisse l'ancien libellé dans une fiche. Le texte courant, à l'emplacement d'origine, porte l'édition vérifiée. `Q-030` conserve les identifiants `v0.6.2-draft` remplacés par `v0.6.3-draft` : l'ancien numéro reste vrai pour le lot précédent, il n'est plus le numéro de ce lot.

## Index

| Fiche | Statut | Emplacement | Motif |
|---|---|---|---|
| Q-001 | FAUX | AIMS_SCOPE.md, section 8.2 | Le registre compte 27 clauses : 25 PARTIAL et 2 OPEN (AUD-7.2, AUD-9.2). AUD-5.1 et AUD-9.3 sont PARTIAL. La version du périmètre n'est pas 0.4.0-draft. |
| Q-002 | FAUX | AIMS_SCOPE.md, tableau 3.1 | Le mot « complets » ne tient pas : le corpus est un brouillon, et la parenthèse ne couvre pas les clauses 4 à 10. |
| Q-003 | FAUX | AIMS_SCOPE.md, tableau 3.1 | Le manifeste exclut son propre fichier, les jetons RFC 3161, break_02_events.jsonl et sidecar_benchmark_report.json. Ce n'est pas le lot entier. |
| Q-004 | NON_VERIFIABLE | AIMS_SCOPE.md, section 6 | L'observation Windows Python 3.15.2 n'est pas reproductible ici. Cette machine exécute Python 3.12.3. La CI vise 3.10, 3.11 et 3.12. |
| Q-005 | FAUX | AIMS_SCOPE.md, section 6 | rfc3161_anchor.py (ancrage) et zenodo_deposit.py appellent le réseau. La vérification locale du jeton, elle, reste hors ligne. |
| Q-006 | FAUX | AIMS_SCOPE.md, tableau 3.1 | Le statut unique « En attente d'action humaine » couvre GOVERNANCE_APPROVAL_RECORD.json, dont le statut de fichier est HUMAN_SIGNED. La mention « ISO 19011 » sans année est précisée en ISO 19011:2026. |
| Q-007 | FAUX | AIMS_CONTEXT.md, section 3, point 4 | Le registre marque PARTIAL les clauses 5.1, 6.1.4, 8.4 et 9.3. Seuls AUD-7.2 et AUD-9.2 sont OPEN. |
| Q-008 | FAUX | AI_OBJECTIVES.json, OBJ-05, title | Il n'y a pas 4 clauses OPEN. Le titre et le constat chiffré sont faux. |
| Q-009 | NON_VERIFIABLE | AI_OBJECTIVES.json, OBJ-04, observed_current | 46,248 ms est le p99 client d'un seul passage. Un second passage le 2026-12-03, même script, donne 50,46 ms. Les compteurs du passage (120 requêtes, 0 erreur, pas de split-brain) se reproduisent ; cette milliseconde non. |
| Q-010 | FAUX | AUDIT_MANDATE_RFP_9_2.md, objet anglais | Le lot courant n'est pas v0.5.0-draft. |
| Q-011 | FAUX | ISO19011_AUDIT_CHECKLIST.md, en-tête | ISO 19011:2018 a été retirée le 2026-05-27 et remplacée par ISO 19011:2026. L'en-tête la donnait comme référentiel authentique. |
| Q-012 | DEMONTRE | ISO19011_AUDIT_CHECKLIST.md, en-tête (texte d'origine dans Q-011) | Les libellés sans année « ISO/IEC 23894 » et « ISO/IEC 42005 » figurent dans l'en-tête conservé à Q-011. Les éditions publiées sont ISO/IEC 23894:2023 (2023-02-06) et ISO/IEC 42005:2025 (2025-05-28). Aucun amendement n'a été recensé pour 23894. |
| Q-013 | FAUX | ISO19011_AUDIT_CHECKLIST.md, phase 1, en-tête de colonne | L'en-tête de colonne présentait 1.1, 1.2 et 1.3 comme des contrôles ISO 19011. La clause 1 de ISO 19011 est le domaine d'application, dans l'édition 2018 comme dans l'édition 2026. Ces numéros sont des repères locaux. |
| Q-014 | FAUX | ISO19011_AUDIT_CHECKLIST.md, en-tête (texte d'origine dans Q-011) | Loi 25 (LQ 2021, c. 25, Québec) existe. Aucune ligne de la checklist ne cite un article ni une preuve au titre de cette loi. La lister comme référentiel authentique de cette liste est faux. Le libellé d'origine est dans Q-011. |
| Q-015 | FAUX | SoA.json, title | Le tableau A.1 compte 38 mesures (A.2 à A.10). Ce fichier en contient 20. Les 18 autres n'ont ni ligne d'inclusion ni motif d'exclusion. La clause 6.1.3 demande cette justification. Le fichier reste un brouillon partiel, pas une déclaration d'applicabilité complète. |
| Q-016 | FAUX | SoA.json, A.7.2, title | A.7.2 existe. Son nom publié est « Data for development and enhancement of AI system », pas l'entraînement ni l'évaluation de modèles. |
| Q-017 | FAUX | SoA.json, A.7.2, applicable et justification | L'exclusion NOT_APPLICABLE repose sur l'intitulé inexact de A.7.2. L'absence d'entraînement de modèles ne tranche pas cette mesure. |
| Q-018 | FAUX | SoA.json, A.7.4, title | A.7.4 est la qualité des données. La provenance est A.7.5, absente de ce fichier. |
| Q-019 | FAUX | SoA.json, A.9.2, title | A.9.2 existe. Son nom publié est « Processes for responsible use of AI systems ». L'ajout « supervision humaine » n'est pas le nom de la mesure. |
| Q-020 | FAUX | SoA.json, A.10.2, title | A.10.2 existe. Son nom publié est « Allocating responsibilities », pas une mesure limitée aux fournisseurs. Les fournisseurs sont A.10.3. |
| Q-021 | FAUX | SoA.json, A.10.3, title | A.10.3 existe. Son nom publié est « Suppliers ». « Partenaires » n'en fait pas partie. |
| Q-022 | NON_VERIFIABLE | generate_audit_register.py, preuve AUD-4.1 | RAPPORT_PROVENANCE_ABC.md n'est pas dans ce dépôt. Le citer comme preuve observée de AUD-4.1 ne se vérifie pas ici. |
| Q-023 | FAUX | INTERNAL_AUDIT_PROGRAM.md, section 3, point 2 | La parenthèse nomme plus de cinq éléments et omet BREAK-05, qui existe (5 tests). La commande unittest en dessous, elle, lance tous les test_*.py. |
| Q-024 | FAUX | AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md, section 6 | AUD-5.1 et AUD-9.3 sont PARTIAL. Un blob de signature du 2026-12-01 est présent. Il ne clôt pas ces clauses et ne se revérifie pas sans la chaîne publique. |
| Q-025 | FAUX | INTERESTED_PARTIES.json, PARTY-USR-05 | AUD-6.1.4 et AUD-8.4 sont PARTIAL, pas OPEN. |
| Q-026 | FAUX | AI_RISK_REGISTER.jsonl, RISK-AI-06, title | Une approbation locale HUMAN_SIGNED existe. Les compétences (AUD-7.2) et l'audit indépendant (AUD-9.2) restent ouverts. Le titre nie l'approbation. |
| Q-027 | NON_VERIFIABLE | AI_RISK_REGISTER.jsonl, residual_score et residual_level | Les scores inhérents suivent min(25, round(P × G × F_auto)) et ont été recalculés (6/6). Aucun calcul du score résiduel n'existe dans le dépôt. Les six lignes d'origine sont ci-dessous. |
| Q-028 | FAUX | orcid_work_v3.json, url et external-id | Aucun tag git v0.6.2-draft n'existe (tags présents : v0.6.0-draft, v0.6.1-draft). L'URL de release ne résout pas un objet publié. Elle est remplacée par l'URL du dépôt, qui existe. Aucune release n'a été créée. |
| Q-029 | NON_VERIFIABLE | ISO19011_AUDIT_CHECKLIST.md, titre | Le titre ne donnait pas l'édition. L'édition courante est ISO 19011:2026. L'ancien titre est conservé ici. |
| Q-030 | DEMONTRE | AIMS_SCOPE.md, section 1 | Changement d'identifiant de lot après modification du contenu scellé. L'ancien identifiant v0.6.2-draft reste celui du lot précédent, décrit dans CHANGELOG.md. Ce n'est pas une affirmation fausse : le texte d'origine est gardé ici. |
| Q-031 | NON_VERIFIABLE | AIMS_RESOURCES.json et déclaration | Observation Python 3.15.2 encore présente hors de Q-004. |
| Q-032 | FAUX | RISK_TREATMENT.json | AUD-5.1 et AUD-9.3 marqués OPEN. |
| Q-034 | DEMONTRE | audit_register.jsonl | Décompte antérieur de 20 contrôles, conservé. |
| Q-035 | FAUX | RISK_TREATMENT.json | Score inhérent 16 au lieu de 15. |
| Q-036 | FAUX | Checklist et README | Titre qui présentait la liste comme faite selon ISO 19011:2026. |
| Q-037 | DEMONTRE | rfc3161_anchor.py | User-Agent figé sur 0.6.2-draft. |
| Q-038 | NON_VERIFIABLE | RISK_TREATMENT.json | Scores résiduels sans calcul. |
| Q-039 | FAUX | README, périmètre, ressources, citations | Phrases « stdlib uniquement / zéro dépendance tierce » devenues fausses quand ECDSA passe par `cryptography`. L'arithmétique maison est déplacée dans `quarantine/supela_p256.py`, pas supprimée. |
