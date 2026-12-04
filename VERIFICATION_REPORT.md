# Rapport de vérification normative — Supela AIMS (`v0.6.3-draft`)

Date de la revue : 2026-12-03. Dépôt : `gadboisjean1000-arch/supela-aims-audit`. Point de départ : `main` au commit `e4e187d0e68ac07700d3eb6c38be06612bf72a31` (lot `v0.6.2-draft`, PR #1 fusionnée).

Ce rapport est une auto-vérification. Il n'est pas une certification ISO/IEC 42001, ni un audit interne au sens de la clause 9.2, ni une signature de direction. `AUD-9.2` reste `OPEN`. Aucune signature humaine n'a été créée. Aucune chaîne de clés n'a été ajoutée.

Les textes jugés faux, non vérifiables, ou d'édition dépassée sont dans `quarantine/`, intacts. Rien n'a été supprimé. L'emplacement d'origine garde un pointeur.

## Méthode

- Éditions : pages de catalogue ISO et IEC consultées le 2026-12-03 (stade 60.60, date de publication, amendements listés).
- Intitulés de l'annexe A : catalogues publics concordants qui reproduisent le tableau A.1 (docs.modulos.ai, iso42001toolkit.com). Ce dépôt ne contient pas le PDF de la norme. Un désaccord entre ces catalogues aurait été marqué `NON_VERIFIABLE`. Ils concordent sur les numéros et les noms anglais utilisés ici.
- Chiffres du dépôt : comptage des fichiers, `python -m unittest discover -s . -p "test_*.py"`, recalcul `min(25, round(P × G × F_auto))`, second passage de `run_sidecar_benchmark.run_benchmark` sans remplacer `sidecar_benchmark_report.json`.
- Machine de cette revue : Python 3.12.3. Avant modification : 58 tests, OK, en 3,758 s. Le manifeste alors en place vérifiait 51 fichiers, empreinte `e624487a745cf44e3663063bb17205c8c6da47821f05e39d712c971691d85dcc`.

L'empreinte du nouveau lot n'est pas recopiée ici : elle dépend de ce fichier. Elle est dans `MANIFEST_AIMS.sha256.json`. Le jeton courant est dans `TIMESTAMP_RFC3161.json`.

## Éditions

| Document | État au 2026-12-03 | Dans le lot avant revue |
|---|---|---|
| ISO/IEC 42001:2023 | Édition 1, publiée le 2023-12-18, stade 60.60. Aucun amendement ni corrigendum au catalogue ISO/IEC. Les adoptions européennes « 2026 » reprennent ce texte. | Cité, et c'est la bonne édition. |
| ISO 19011 | ISO 19011:2026 publiée le 2026-05-27 (4e édition). ISO 19011:2018 retirée le même jour. | `ISO 19011:2018` était cité comme référentiel authentique. Corrigé. Ancien texte : `quarantine/Q-011.md`. |
| ISO/IEC 23894:2023 | Publiée le 2023-02-06. Aucun amendement recensé. | Cité sans année. Précisé. |
| ISO/IEC 42005:2025 | Publiée le 2025-05-28. | Cité sans année. Précisé. |
| ISO/IEC 42006:2025 | Publiée le 2025-07-07. Exigences pour les organismes qui auditent et certifient un AIMS, en plus d'ISO/IEC 17021-1. | Non cité. Le lot ne revendique pas cette certification. |
| ISO/IEC 42002 | Absente du catalogue ISO/IEC JTC 1/SC 42 consulté. | La note du checklist dit que ce numéro n'est pas la norme de risque ni d'impact. Cette note est exacte. |
| ISO/IEC 42003 | ISO/IEC AWI 42003, stade 20.00, non publié. Guide de mise en œuvre, pas une édition de 42001. | Non cité. |
| ISO/IEC 27001 | Non cité. Édition courante : ISO/IEC 27001:2022 plus amendement 1:2024 (action climatique). L'édition 2013 est retirée. | Aucune phrase à corriger. |
| NIST AI RMF | Non cité. AI RMF 1.0 (NIST AI 100-1, 26 janvier 2023) est encore le texte publié. NIST indique une révision en cours, sans nouveau numéro publié au 1er décembre 2026. Profil génératif NIST AI 600-1 du 26 juillet 2024, non cité. | Aucune phrase à corriger. |
| Règlement (UE) 2024/1689 | Non cité. Texte consolidé au 27 juillet 2026 par le règlement (UE) 2026/1744 (8 juillet 2026). Entrée en vigueur le 1er août 2024. Application générale le 2 août 2026. Haut risque de l'annexe III : 2 décembre 2027. Haut risque de l'annexe I : 2 août 2028. Certaines interdictions nouvelles et la transition de l'article 50(2) : 2 décembre 2026. | Aucune phrase à corriger. Le lot ne dit rien de ce calendrier. |

## Tableau

| Id | Affirmation | Emplacement | Statut | Preuve |
|---|---|---|---|---|
| C01 | ISO/IEC 42001:2023 est l'édition courante, sans amendement. | README, registre, déclaration, checklist | DEMONTRE | Catalogue ISO, stade 60.60, publication 2023-12-18. Page IEC sans amendement. |
| C02 | Les 27 clauses du registre (4.1 à 4.4, 5.1 à 5.3, 6.1.1 à 6.1.4, 6.2, 6.3, 7.1 à 7.5, 8.1 à 8.4, 9.1 à 9.3, 10.1, 10.2) existent dans ISO/IEC 42001:2023. | `audit_register.jsonl` | DEMONTRE | Ces numéros sont ceux du sommaire HLS de la norme. Aucun numéro absent n'est cité. |
| C03 | L'annexe A a les domaines A.2 à A.10 et 38 mesures. Les 20 identifiants de `SoA.json` existent. | `SoA.json` | DEMONTRE | Catalogues publics concordants du tableau A.1. |
| C04 | ISO/IEC 23894:2023 est l'édition publiée de la gestion des risques IA. | Checklist, après précision | DEMONTRE | Catalogue ISO, publication 2023-02-06. Ancien libellé sans année dans `quarantine/Q-011.md` et `Q-012.md`. |
| C05 | ISO/IEC 42005:2025 est l'édition publiée de l'évaluation d'impact. | Checklist, après précision | DEMONTRE | Catalogue ISO, publication 2025-05-28. |
| C06 | ISO/IEC 42006:2025 existe et n'était pas une référence du corpus. Le lot ne se dit pas certifié par un organisme accrédité. | Corpus d'exigences, hors ce rapport | DEMONTRE | Aucune occurrence hors `VERIFICATION_REPORT.md`, `CHANGELOG.md` et `quarantine/`, qui le nomment pour constater cette absence. Catalogue ISO, publication 2025-07-07. |
| C07 | ISO/IEC 27001 n'était pas une référence du corpus. L'édition courante est 2022 avec l'amendement 1:2024. | Corpus d'exigences, hors ce rapport | DEMONTRE | Aucune occurrence de `27001` hors ce rapport et le changelog de la revue. Catalogue ISO. |
| C08 | Le NIST AI RMF 1.0 n'était pas une référence du corpus. C'est encore le texte publié. Une révision est annoncée, pas publiée. | Corpus d'exigences, hors ce rapport | DEMONTRE | Aucune occurrence de `NIST` comme référentiel de risque hors ce rapport. Page NIST AI RMF, état au 1er décembre 2026. |
| C09 | Le règlement (UE) 2024/1689 n'était pas une référence du corpus. Son calendrier a été modifié en 2026. | Corpus d'exigences, hors ce rapport | DEMONTRE | Aucune occurrence de `2024/1689` ni de `AI Act` hors ce rapport. EUR-Lex consolidé `02024R1689-20260727` et calendrier de la Commission. |
| C10 | Il n'y a pas d'ISO/IEC 42002 publiée. La note du checklist, qui refuse d'en faire la norme de risque ou d'impact, est exacte. | Checklist | DEMONTRE | Catalogue SC 42 : 42001, AWI 42003, 42005, 42006. Pas de 42002. |
| C11 | `ISO 19011:2018` était le référentiel d'audit authentique du lot. | Checklist, en-tête d'origine | FAUX | Retirée le 2026-05-27. Remplacée dans le texte courant par ISO 19011:2026. Texte d'origine : `quarantine/Q-011.md`. |
| C12 | ISO 19011:2026 est l'édition publiée des lignes directrices d'audit. | Checklist, README, mandat, compétences, Zenodo | DEMONTRE | Catalogue ISO, publication 2026-05-27. Les libellés sans année sont dans `quarantine/Q-029.md`. |
| C13 | Les repères 1.1, 1.2 et 1.3 sont des contrôles ISO 19011. | Checklist, phase 1 | FAUX | La clause 1 est le domaine d'application, en 2018 comme en 2026. Texte d'origine : `quarantine/Q-013.md`. |
| C14 | La Loi 25 du Québec est un référentiel de cette checklist. | Checklist, en-tête d'origine | FAUX | La loi existe (LQ 2021, c. 25). Aucune ligne ne cite un article ni une preuve. `quarantine/Q-014.md`. |
| C15 | Le registre a 27 clauses, 25 `PARTIAL`, 2 `OPEN` (`AUD-7.2`, `AUD-9.2`), zéro `COMPLIANT`, zéro `CLOSED`. | `audit_register.jsonl`, README, déclaration, NC-003, phase 3 de la checklist | DEMONTRE | Comptage du fichier le 2026-12-03, avant et après les pointeurs de preuve. |
| C16 | 23 clauses `PARTIAL`, 4 `OPEN`, version `0.4.0-draft`, signature encore attendue pour `AUD-5.1` et `AUD-9.3`. | `AIMS_SCOPE.md`, section 8.2 | FAUX | Contredit C15. `quarantine/Q-001.md`. |
| C17 | Les clauses 5.1, 6.1.4, 8.4, 7.2, 9.2 et 9.3 « restent ouverts (`OPEN`) ». | `AIMS_CONTEXT.md`, section 3 | FAUX | 5.1, 6.1.4, 8.4 et 9.3 sont `PARTIAL`. `quarantine/Q-007.md`. |
| C18 | Quatre clauses `OPEN`, dont `AUD-5.1` et `AUD-9.3`. | `AI_OBJECTIVES.json`, OBJ-05 | FAUX | `quarantine/Q-008.md`. |
| C19 | Version `v0.5.0-draft`, registre `23 PARTIAL` et `4 OPEN`, `AUD-5.1` et `AUD-9.3` strictement `OPEN`. | `AUDIT_MANDATE_RFP_9_2.md`, section anglaise | FAUX | `quarantine/Q-010.md`. Le nombre 27, dans la même phrase, est exact (C15). |
| C20 | Les clauses 6.1.4 et 8.4 sont actuellement `OPEN`. | `INTERESTED_PARTIES.json`, PARTY-USR-05 | FAUX | Elles sont `PARTIAL`. `quarantine/Q-025.md`. |
| C21 | L'approbation de direction `AUD-5.1` et `AUD-9.3` est un écart ouvert d'approbation absente. | `AIA-001`, section 6 | FAUX | Statut `PARTIAL`. Un blob du 2026-12-01 est présent. Il ne clôt pas ces clauses. `quarantine/Q-024.md`. |
| C22 | Le groupe qui contient `GOVERNANCE_APPROVAL_RECORD.json` est uniformément « en attente d'action humaine ». | `AIMS_SCOPE.md`, tableau 3.1 | FAUX | Le fichier est `HUMAN_SIGNED`. Compétences et audit restent ouverts. `quarantine/Q-006.md`. |
| C23 | Le risque RISK-AI-06 est l'« absence d'approbation humaine formelle ». | `AI_RISK_REGISTER.jsonl` | FAUX | L'enregistrement d'approbation existe. Compétences et audit manquent. `quarantine/Q-026.md`. |
| C24 | Le corpus documentaire AIMS est « complet ». | `AIMS_SCOPE.md`, tableau 3.1 | FAUX | Brouillons non ratifiés. La parenthèse ne liste pas les clauses 4 à 10. `quarantine/Q-002.md`. |
| C25 | Le scellement couvre « le lot complet ». | `AIMS_SCOPE.md`, tableau 3.1 | FAUX | Hors empreinte : le manifeste lui-même, les jetons RFC 3161, `break_02_events.jsonl`, `sidecar_benchmark_report.json`. `quarantine/Q-003.md`. |
| C26 | L'environnement couvert n'a aucun appel réseau sortant, et ces appels relèvent de `supela_paquet/`. | `AIMS_SCOPE.md`, section 6 | FAUX | `rfc3161_anchor.py` et `zenodo_deposit.py` appellent le réseau. La vérification du jeton reste hors ligne. `quarantine/Q-005.md`. |
| C27 | `SoA.json` est la déclaration d'applicabilité de l'annexe A. | `SoA.json`, titre | FAUX | 20 mesures sur 38. Sans motif d'exclusion : A.2.3, A.4.3, A.4.5, A.5.5, A.6.1.3, A.6.2.2, A.6.2.3, A.6.2.5, A.6.2.7, A.7.3, A.7.5, A.7.6, A.8.3, A.8.4, A.8.5, A.9.3, A.9.4, A.10.4. La clause 6.1.3 demande cette justification. `quarantine/Q-015.md`. |
| C28 | A.7.2 s'intitule « données pour l'entraînement et l'évaluation de modèles ». | `SoA.json`, A.7.2 | FAUX | Le nom publié est les données pour le développement et l'amélioration du système d'IA. L'identifiant A.7.2 existe (C03). `quarantine/Q-016.md`. |
| C29 | A.7.2 est `NOT_APPLICABLE` parce que Supela n'entraîne pas de modèle. | `SoA.json`, A.7.2 | FAUX | Le motif repose sur C28. L'exclusion n'est pas démontrée. `quarantine/Q-017.md`. |
| C30 | A.7.4 couvre « qualité et provenance ». | `SoA.json`, A.7.4 | FAUX | A.7.4 est la qualité. La provenance est A.7.5, absente du fichier. `quarantine/Q-018.md`. |
| C31 | Le nom de A.9.2 inclut « supervision humaine ». | `SoA.json`, A.9.2 | FAUX | Le nom publié est les processus d'utilisation responsable. L'identifiant existe. `quarantine/Q-019.md`. |
| C32 | A.10.2 se limite aux fournisseurs tiers. | `SoA.json`, A.10.2 | FAUX | Le nom publié est la répartition des responsabilités. Les fournisseurs sont A.10.3. `quarantine/Q-020.md`. |
| C33 | A.10.3 s'intitule « fournisseurs et partenaires ». | `SoA.json`, A.10.3 | FAUX | Le nom publié est Suppliers. `quarantine/Q-021.md`. |
| C34 | Le programme demande la ré-exécution de « 5 suites (`BREAK-01..04`, sidecar et registre) ». | `INTERNAL_AUDIT_PROGRAM.md` | FAUX | La parenthèse ne fait pas cinq, et elle omet BREAK-05. La commande `unittest` en dessous lance tous les `test_*.py`. `quarantine/Q-023.md`. |
| C35 | Une release GitHub `v0.6.2-draft` existe à l'URL ORCID. | `orcid_work_v3.json` | FAUX | Tags présents : `v0.6.0-draft`, `v0.6.1-draft`. Pas de tag `v0.6.2-draft`. URL remplacée par celle du dépôt. Ancienne URL : `quarantine/Q-028.md`. Aucune release n'a été créée. |
| C36 | Python 3.15.2 a été observé sur le poste Windows. | `AIMS_SCOPE.md`, `AIMS_RESOURCES.json`, déclaration | NON_VERIFIABLE | Cette revue tourne sous Python 3.12.3. `quarantine/Q-004.md` et `quarantine/Q-031.md`. |
| C37 | `RAPPORT_PROVENANCE_ABC.md` est une preuve observée de AUD-4.1. | `audit_register.jsonl`, `generate_audit_register.py` | NON_VERIFIABLE | Fichier absent de ce dépôt. `quarantine/Q-022.md`. |
| C38 | Le p99 client du banc est 46,248 ms. | `AI_OBJECTIVES.json`, OBJ-04, et `sidecar_benchmark_report.json` | NON_VERIFIABLE | Second passage, même fonction, Python 3.12.3 : p99 client 50,46 ms, p99 serveur 50,37 ms. Le rapport historique n'a pas été écrasé. `quarantine/Q-009.md`. |
| C39 | Les scores résiduels 4, 4, 6, 6, 8 et 9 sont des mesures. | `AI_RISK_REGISTER.jsonl`, `RISK_TREATMENT.json` | NON_VERIFIABLE | Aucun calcul de résiduel dans le dépôt. Les scores inhérents, eux, sont en C47. `quarantine/Q-027.md` et `quarantine/Q-038.md`. |
| C40 | Le blob `human_signature_b64` est une signature ECDSA valide du texte actuel. | `GOVERNANCE_APPROVAL_RECORD.json` | NON_VERIFIABLE | La chaîne publique n'est pas dans le dépôt. Le disclaimer dit que l'empreinte a été calculée sur l'ancien disclaimer. Aucune nouvelle signature n'a été produite. |
| C41 | `SUPELA-Ω-NOR-007` est un DIS non ratifié. | `AIMS_SCOPE.md`, section 1 | NON_VERIFIABLE | Document hors dépôt. |
| C42 | La chaîne CMS du jeton RFC 3161 est authentique. | `TIMESTAMP_RFC3161.json` | NON_VERIFIABLE | Le reçu dit `cms_signature_verified: false`. Le code vérifie l'empreinte et le nonce, pas la signature du TSA. |
| C43 | La déclaration compte 58 méthodes de test, avec la répartition 8, 7, 5, 8, 5, 3, 2, 11, 5, 4. | `DECLARATION_CONFORMITE_REDUITE.md` | DEMONTRE | Comptage AST des `test_*`, et exécution : 58 tests OK avant cette modification. |
| C44 | BREAK-01 couvre 8 tests et 25 combinaisons d'autorité (5 niveaux × 5). | `test_break_01.py`, OBJ-01 | DEMONTRE | `test_08_exhaustive_25_authority_matrix` assert `combinations == 25`. Inclus dans les 58 tests OK. |
| C45 | BREAK-02 a 7 tests, 7 scénarios et 62 événements chaînés dans le fichier conservé. | `break_02_events.jsonl`, OBJ-02 | DEMONTRE | 62 lignes, scénarios A à G, 7 tests OK. Le fichier est hors manifeste parce que les clés sont éphémères. |
| C46 | Le banc fait 8 fils, 120 requêtes, 0 erreur inattendue, 24 rejets 403, chaîne valide, signatures valides, pas de split-brain. | `run_sidecar_benchmark.py` | DEMONTRE | Le script : 8 × 3 parcours × 5 requêtes = 120. Second passage le 2026-12-03 : ces compteurs et ces booléens se reproduisent, y compris 73 événements persistés. Les millisecondes non (C38). |
| C47 | Score inhérent = min(25, round(P × G × F_auto)). Les six risques suivent cette formule. | `AI_RISK_METHOD.md`, `AI_RISK_REGISTER.jsonl` | DEMONTRE | Recalcul : 20, 20, 20, 15, 15, 12. Six égalités. |
| C48 | Le code n'importe que la bibliothèque standard. | Modules `*.py` | DEMONTRE | Revue des `import`. Aucune dépendance tierce. |
| C49 | L'implémentation est conforme au RFC 6979 bit à bit. | `supela_p256.py` | FONCTIONNEL_NON_PROUVE | `_rfc6979_generate_k` suit la construction HMAC-SHA-256. Les vecteurs d'essai de l'annexe du RFC n'ont pas été rejoués. Les tests signent et vérifient. |
| C50 | Les signatures P-256 de ce module sont low-S. | `supela_p256.py` | DEMONTRE | Si `s` dépasse `P256_HALF_N`, `sign_digest` le remplace par `P256_N - s`, donc `s` redescend au plus à N/2. `verify_digest` refuse `s > N/2`. BIP-62 est un document Bitcoin : le nom est une analogie, pas une clause ISO. |
| C51 | La route `POST /proofs/revoke` existe. | `supela_sidecar.py`, `test_sidecar.py` | DEMONTRE | Le chemin est dans le serveur. `test_sidecar.py` l'appelle. Suite OK avant modification. |
| C52 | L'ORCID `0009-0001-5361-6795` est un enregistrement public au nom de Jean François Gadbois. | `CITATION.cff`, `orcid_work_v3.json` | DEMONTRE | API publique `pub.orcid.org` : given-names « Jean François », family-name « Gadbois », credit-name « Supela ». Le dépôt écrit « Jean-François » avec un trait d'union. `remote_push_executed` est faux. Aucun DOI n'est affirmé. |
| C53 | Un statut `PARTIAL` du registre établit que la clause ISO est satisfaite en partie. | `audit_register.jsonl` | FONCTIONNEL_NON_PROUVE | Auto-évaluation. Les textes disent déjà « non certifié ». Aucun auditeur indépendant n'a signé. `AUD-9.2` est `OPEN`. |
| C54 | La checklist satisfait ISO 19011:2026. | Checklist | FONCTIONNEL_NON_PROUVE | L'édition citée est la bonne (C12). La liste n'a pas été réécrite. Le détail des ajouts 2026 n'a pas été lu dans la norme. |
| C55 | Le p99 du banc reste sous 100 ms. | OBJ-04, cible | FONCTIONNEL_NON_PROUVE | 46,248 ms dans le rapport historique, 50,46 ms au second passage, une seule machine. Ce n'est pas une borne prouvée. |
| C56 | Les gravités « estimée » de AIA-001 (élevée, modérée) sont des mesures. | `AIA-001`, section 4 | FONCTIONNEL_NON_PROUVE | Le texte dit « estimée ». Aucun calcul ne les produit. |
| C57 | Les avertissements « non certifié », « non ratifié », zéro `COMPLIANT` concordent avec le registre. | README, déclaration, NC-003, phase 3 | DEMONTRE | Lecture croisée avec C15. |
| C58 | Un blob de signature, le statut `HUMAN_SIGNED`, la date `2026-12-01T16:24:05Z` et le certificat `HUMAN-DIR-APPROVER-01` sont dans le fichier d'approbation. | `GOVERNANCE_APPROVAL_RECORD.json` | DEMONTRE | Lecture du JSON. La validité cryptographique est C40, pas cette ligne. |
| C59 | Les suites BREAK-01 et BREAK-02 montrent, sur leurs scénarios, le refus d'amplification et la rétraction sans effacement. | `test_break_01.py`, `test_break_02.py` | DEMONTRE | 8 et 7 tests OK avant modification. Cela ne démontre pas la conformité de l'organisme à ISO/IEC 42001 (C53). |
| C60 | `rfc3161_anchor.py verify` contrôle l'empreinte SHA-256 et le nonce du jeton, pas la chaîne CMS. | `rfc3161_anchor.py`, reçu | DEMONTRE | Code et champ `verification_scope` du reçu `v0.6.2-draft`. Le jeton de `v0.6.3-draft` est produit après ce rapport, hors manifeste. |
| C61 | Aucun DOI Zenodo n'est affirmé. | `CITATION.cff`, `orcid_work_v3.json` | DEMONTRE | Pas de champ DOI. La note ORCID dit qu'aucun DOI n'a été inventé et que l'envoi distant n'a pas été fait. |
| C62 | Les mentions « ISO 19011 » sans année désignaient une édition identifiable. | README, mandat, compétences, Zenodo, titre de checklist | NON_VERIFIABLE | L'édition n'était pas écrite. Le texte courant cite ISO 19011:2026 sans dire que la checklist a été réécrite pour elle. Anciens libellés : `quarantine/Q-029.md`. Le titre intermédiaire « selon ISO 19011:2026 » est dans `quarantine/Q-036.md`. |
| C63 | `RISK_TREATMENT.json` maintenait `AUD-5.1`, `AUD-7.2`, `AUD-9.2` et `AUD-9.3` en `OPEN`. | `RISK_TREATMENT.json`, RISK-AI-06 | FAUX | `AUD-5.1` et `AUD-9.3` sont `PARTIAL`. Phrase d'origine : `quarantine/Q-032.md`. |
| C65 | Le score inhérent de RISK-AI-04 dans le plan de traitement était 16. | `RISK_TREATMENT.json` | FAUX | `min(25, round(3 × 4 × 1,25))` vaut 15, déjà le chiffre du registre. Ancien nombre : `quarantine/Q-035.md`. |

## Compléments ajoutés

Tous sont des brouillons à compléter par Jean. Aucun n'est approuvé. Aucun ne passe une clause à `CLOSED` ou `COMPLIANT`. Le détail est dans [complements_42001/README.md](complements_42001/README.md).

| Pièce | Rôle |
|---|---|
| `SoA.json` | Les 18 mesures manquantes de l'annexe A sont ajoutées avec `applicability_decision: NON_TRANCHEE`. Le fichier porte maintenant les 38 identifiants. Ce n'est pas une déclaration approuvée : les motifs d'exclusion restent à écrire. L'ancien décompte « 20 contrôles » est dans `quarantine/Q-034.md`. |
| `complements_42001/ANNEXE_A_CARTOGRAPHIE.md` | Table des 38 noms publiés et renvoi vers la ligne SoA. |
| `complements_42001/CARTOGRAPHIE_CLAUSES.md` | Sous-clauses 7.5.1 à 7.5.3, 9.2.1, 9.2.2, 9.3.1 à 9.3.3, sans statut de conformité. |
| `complements_42001/MODELE_APPRECIATION_RISQUE.md` | Fiche vide pour 6.1.2 et 8.2. ISO/IEC 23894:2023 est citée comme guide, pas comme conformité. |
| `complements_42001/MODELE_EVALUATION_IMPACT.md` | Fiche vide pour 6.1.4, 8.4 et A.5.5. ISO/IEC 42005:2025 est citée comme guide, pas comme conformité. |
| `complements_42001/procedures/P-6.3-modifications.md` | Procédure de modification, non exécutée. |
| `complements_42001/procedures/P-7.5-informations-documentees.md` | Procédure 7.5, conservation et accès encore ouverts. |
| `complements_42001/procedures/P-8.1-maitrise-operationnelle.md` | Limite au loopback local. Pas d'autorisation de production. |
| `complements_42001/procedures/P-9.2-audit-interne.md` | Renvoie au programme existant. `AUD-9.2` reste `OPEN`. |
| `complements_42001/procedures/P-9.3-revue-direction.md` | Revue non tenue. `AUD-9.3` reste `PARTIAL`. |
| `complements_42001/procedures/P-10.2-actions-correctives.md` | Ne remplace pas le journal existant. Un test qui passe ne clôt pas une clause. |
| `complements_42001/records/REGISTRE_PREUVES.json` | Index des fichiers présents et des trous. |
| `complements_42001/records/REVUE_DIRECTION_BROUILLON.json` | Statut `NON_TENUE`. |
| `complements_42001/records/JOURNAL_MODIFICATIONS.json` | Liste d'entrées vide. |

Le modèle anglais du mandat d'audit énonce maintenant `v0.6.3-draft`, 25 `PARTIAL` et 2 `OPEN`. Les phrases fausses restent dans `quarantine/Q-010.md`.

## Décomptes

Comptage des lignes C01 à C62 plus C63 et C65. Il n'y a pas de C64.

| Statut | Nombre |
|---|---|
| DEMONTRE | 26 |
| FONCTIONNEL_NON_PROUVE | 5 |
| FAUX | 25 |
| NON_VERIFIABLE | 8 |
| Total | 64 |

## Ce qui reste vrai dans le lot

Le code, les tests et les brouillons restent. Les statuts du registre n'ont pas été promus. La signature du 2026-12-01 n'a pas été refaite : elle ne couvre pas les textes modifiés depuis, y compris cette revue. `production_authorized` reste faux tant que les portes humaines ouvertes et la chaîne publique manquante ne sont pas levées par Jean, pas par ce rapport.

---

## Normalisation CTO & ISO/IEC 42001:2023 (2026-12-04 — `v0.6.4-draft`)

> Les sections ci-dessus (C01..C65 et décomptes au 2026-12-03) sont conservées intactes conformément à la monotonie $K_t \subseteq K_{t+1}$.

Ajouts exécutables vérifiés dans `v0.6.4-draft` :
- `SoA.json` : les 38 contrôles portent désormais un champ uniforme `applicability_decision` sans trancher les 18 contrôles `NON_TRANCHEE` ; `A.7.2` conserve ses pointeurs `quarantine/Q-016.md` et `quarantine/Q-017.md` sous `implementation_status: "QUARANTINED"`.
- `schemas/*.schema.json` (8 schémas Draft 2020-12), `aims_iso_validator.py`, `test_aims_iso_validator.py` : validation mécanique fail-closed (`ETABLI` uniquement pour les vérifications mécaniques) ; les portes `AUD-5.1/9.3`, `AUD-7.2`, `AUD-9.2`, les 18 décisions SoA et `SILICON-TPM-2.0` restent explicitement `INCONNU`.
- `tpm_silicon_anchor.py`, `test_tpm_silicon_anchor.py` : sonde et ancrage TPM 2.0 fail-closed sans aucune simulation (`hardware_bound=false` tant qu'une quote `tpm2_checkquote` n'a pas retourné `0`).
- Standards CTO : `SECURITY.md`, `NOTICE`, `.editorconfig`, `pyproject.toml`, `Makefile`, `verify_all.ps1`, CI `.github/workflows/ci.yml` (Linux 3.10–3.12 + Windows 3.12, actions épinglées par SHA).
