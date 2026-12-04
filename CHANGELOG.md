# Changelog

## v0.6.4-draft — 2026-12-04

Normalisation industrielle CTO et durcissement ISO/IEC 42001:2023 sans perte d'historique ni de quarantaine. Aucune signature humaine nouvelle. Aucune clause passée à `CLOSED` ou `COMPLIANT`. `AUD-7.2` et `AUD-9.2` restent `OPEN` ; `AUD-5.1` et `AUD-9.3` restent `PARTIAL` ; les 18 mesures d'annexe A ajoutées dans `SoA.json` restent `NON_TRANCHEE`.

- **Normalisation `SoA.json` :** ajout uniforme de `applicability_decision` sur les 38 contrôles (`APPLICABLE_CANDIDAT`, `NON_TRANCHEE`, `QUARANTINED`), normalisation de `A.7.2` vers `implementation_status: "QUARANTINED"` avec `quarantine_refs` tout en conservant intacts les pointeurs `quarantine/Q-016.md` et `quarantine/Q-017.md`.
- **Contrats JSON Schema Draft 2020-12 (`schemas/`) :** 8 schémas couvrant `SoA.json`, `audit_register.jsonl`, `AI_RISK_REGISTER.jsonl`, `RISK_TREATMENT.json`, `MANIFEST_AIMS.sha256.json`, `GOVERNANCE_APPROVAL_RECORD.json`, `COMPETENCE_REGISTER.json` et les rapports TPM 2.0.
- **Validateur ISO fail-closed :** ajout de `aims_iso_validator.py` et `test_aims_iso_validator.py` (100 % stdlib Python, vérifications SoA, registre, formule de risque, intégrité référentielle, hygiène secrets/LF, export CSV).
- **Adaptateur ancrage silicium TPM 2.0 :** ajout de `tpm_silicon_anchor.py` et `test_tpm_silicon_anchor.py` (mode strict Principe $Q$ : `probe` ne fabrique jamais `hardware_bound=true` ni `ETABLI` ; `verify` requiert `tpm2_checkquote` exit 0).
- **Standards CTO & CI :** ajout de `SECURITY.md`, `NOTICE`, `.editorconfig`, `pyproject.toml`, `Makefile`, `verify_all.ps1` et matrice CI Linux + Windows épinglée par SHA.
- **Jeton RFC 3161 précédent (`v0.6.3-draft`) retiré de l'arbre courant :** commit `1852dab9`, série FreeTSA `184794179`, `genTime` `20261203152334Z`, nonce `3001080952854641400`, `bundle_sha256` `80a90baffb09b7244d9e0f3404e09a79c7ee1dd9838961647a14f57564718a77` (`anchored_at_utc: 2026-12-03T15:23:34Z`). Le jeton courant est celui des fichiers `TIMESTAMP_RFC3161.*` réancrés pour `v0.6.4-draft`.

## v0.6.3-draft — 2026-12-03

Vérification des affirmations normatives. Aucune signature humaine nouvelle. Aucune clause passée à `CLOSED` ou `COMPLIANT`. `AUD-7.2` et `AUD-9.2` restent `OPEN`. `AUD-5.1` et `AUD-9.3` restent `PARTIAL`.

Les textes faux, non vérifiables, ou d'édition dépassée sont déplacés intacts dans `quarantine/`. Un pointeur reste à l'emplacement d'origine. Rien n'a été supprimé. Le tableau affirmation / emplacement / statut / preuve est dans `VERIFICATION_REPORT.md`.

Éditions écrites dans le texte courant, ancien libellé en quarantaine :

- `ISO 19011:2018`, retirée le 2026-05-27, est remplacée par `ISO 19011:2026` (`quarantine/Q-011.md`). La checklist n'a pas été réécrite pour l'édition 2026.
- `ISO/IEC 23894` est précisé `ISO/IEC 23894:2023`.
- `ISO/IEC 42005` est précisé `ISO/IEC 42005:2025`.

Le jeton RFC 3161 de `v0.6.2-draft` sort de l'arbre courant, comme les jetons précédents. Il reste dans l'historique git. Le jeton courant est celui des fichiers `TIMESTAMP_RFC3161.*` après l'ancrage de ce lot. Il est hors manifeste. Son empreinte doit égaler le `bundle_sha256` de `MANIFEST_AIMS.sha256.json`. La série et `genTime` sont dans `TIMESTAMP_RFC3161.json`. La vérification locale contrôle l'empreinte et le nonce, pas la chaîne CMS.

| Version | Commit sur `main` | Série FreeTSA | genTime | bundle_sha256 |
|---|---|---|---|---|
| `v0.6.2-draft` | `e4e187d0e68ac07700d3eb6c38be06612bf72a31` | `184777347` | `20261203144948Z` | `e624487a745cf44e3663063bb17205c8c6da47821f05e39d712c971691d85dcc` |

Nonce `v0.6.2-draft` : `944377719469061979`. `anchored_at_utc` : `2026-12-03T14:49:48Z`.

### Compléments, toujours dans `v0.6.3-draft`

Les 18 mesures d'annexe A qui manquaient sont ajoutées à `SoA.json` avec la décision `NON_TRANCHEE`. Des modèles, des procédures et des enregistrements vides sont dans `complements_42001/`. Rien n'est approuvé. Les affirmations encore fausses de `AIMS_RESOURCES.json`, `RISK_TREATMENT.json` et du titre de checklist sont déplacées dans `quarantine/`, pas effacées.

Un ancrage intermédiaire de cette branche (série FreeTSA `184789626`, `genTime` `20261203151359Z`, `bundle_sha256` `ded04c4f094dc447f39e6a5f11c8b940b3bd536d1c87d857a70e0da54fa72bbe`) a été remplacé parce que le contenu scellé a encore changé avant la fusion. Le jeton courant est celui des fichiers `TIMESTAMP_RFC3161.*` après le dernier ancrage. Si `rfc3161_anchor.py verify` échoue après une interruption, relancer `python rfc3161_anchor.py anchor`. L'écriture du jeton publie la requête, la réponse et le reçu ensemble après avoir revérifié que le manifeste n'a pas changé pendant l'appel au TSA.

## v0.6.2-draft — 2026-12-03

Correctifs d'intégrité du lot. Aucune signature humaine nouvelle. Aucune clause passée à `CLOSED` ou `COMPLIANT`. `AUD-7.2` et `AUD-9.2` restent `OPEN`. `AUD-5.1` et `AUD-9.3` restent `PARTIAL`.

### Fins de ligne

Les manifestes `v0.6.0-draft` et `v0.6.1-draft` avaient été calculés sur Windows pour `GOVERNANCE_APPROVAL_RECORD.json` et `sidecar_benchmark_report.json` (CRLF, via `Path.write_text` sans `newline="\n"`). Git stockait ces fichiers en LF. `seal_aims_manifest.py --verify` échouait sur un clone LF.

Les writers d'artefacts (`sign_governance_cli.py`, `run_sidecar_benchmark.py`, `seal_aims_manifest.py`, `rfc3161_anchor.py`, `zenodo_deposit.py`) forcent maintenant `newline="\n"`. `.gitattributes` fixe `* text=auto eol=lf`. Les requêtes et jetons RFC 3161 (`.tsq`, `.tsr`) restent binaires.

### Sorties de run hors manifeste

`break_02_events.jsonl` contient des signatures de clés éphémères. `sidecar_benchmark_report.json` contient un port, des latences et une racine de Merkle d'un seul run. Les deux fichiers restent dans le dépôt pour les tests d'invariants. Ils ne sont plus dans `MANIFEST_AIMS.sha256.json`. `audit_integrity_gate.py` reprend la même liste d'exclusions que `seal_aims_manifest.py`.

### Jetons RFC 3161 retirés du répertoire de travail

Un jeton RFC 3161 ne se réécrit pas. Les fichiers `TIMESTAMP_RFC3161.tsq`, `TIMESTAMP_RFC3161.tsr` et `TIMESTAMP_RFC3161.json` de cette version remplacent ceux de `v0.6.1-draft` dans l'arbre courant. Les jetons précédents restent dans l'historique git. Les deux étaient émis par `https://freetsa.org/tsr`. La vérification locale contrôle l'empreinte et le nonce, pas la chaîne CMS (`cms_signature_verified: false`).

| Version | Commit | Série FreeTSA | genTime | bundle_sha256 |
|---|---|---|---|---|
| `v0.6.0-draft` | `3c15a9b4abe4a06f16ca9e577d2a89e9d82de13b` | `183565485` | `20261201163637Z` | `e118d6ea7cf4827ff1478900a4f6716d1a6ebf30b9bf15a59ffdacc430b84599` |
| `v0.6.1-draft` | `c61f9580c4c905883fa61266a9a74b79e071ba12` | `183572096` | `20261201165407Z` | `4a2a8e0e03f3dd8b07d836dd7b8db0ec5753dca031b28187e34cffe994657471` |

Nonce `v0.6.0-draft` : `119989388889152137`. Nonce `v0.6.1-draft` : `1287489122253598825`. `anchored_at_utc` respectifs : `2026-12-01T16:36:34Z` et `2026-12-01T16:54:05Z`.

Le jeton courant est celui des trois fichiers `TIMESTAMP_RFC3161.*` après ce scellement. Ils sont hors manifeste pour qu'un ancrage n'exige pas un second scellement. Son empreinte doit égaler le `bundle_sha256` de `MANIFEST_AIMS.sha256.json`. Les numéros de série et `genTime` sont dans `TIMESTAMP_RFC3161.json`.

### Textes alignés sur le registre

Le disclaimer de `GOVERNANCE_APPROVAL_RECORD.json` disait qu'aucune signature n'existait et que `AUD-5.1` et `AUD-9.3` étaient `OPEN`, alors que `status` est `HUMAN_SIGNED` et que le registre les marque `PARTIAL`. Seule cette phrase a été remplacée. Le blob `human_signature_b64`, `human_cert_id`, `signed_at_utc`, le périmètre et le statut `HUMAN_SIGNED` sont inchangés. L'empreinte ne couvre plus le disclaimer. Jean-François Gadbois doit relancer `sign_governance_cli.py` avec sa clé privée. La chaîne publique n'est toujours pas dans le dépôt.

`DECLARATION_CONFORMITE_REDUITE.md`, `ISO19011_AUDIT_CHECKLIST.md` et l'entrée `NC-003` de `CORRECTIVE_ACTION_LOG.jsonl` décrivent le même état : `AUD-7.2` et `AUD-9.2` ouverts, `AUD-5.1` et `AUD-9.3` partiels, zéro `COMPLIANT`, zéro `CLOSED`. Les liens `file:///C:/Users/Group/...` sont devenus des liens relatifs.

### Version et CI

L'identifiant de lot est `v0.6.2-draft` dans le manifeste, le README, `CITATION.cff`, `citation.bib`, `.zenodo.json`, `orcid_work_v3.json` et `AIMS_SCOPE.md`. La CI (`.github/workflows/ci.yml`) exécute la suite `unittest` et `seal_aims_manifest.py --verify` sur Python 3.10, 3.11 et 3.12. Les actions sont épinglées par empreinte de commit.
