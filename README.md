# Supela AIMS Audit (`v0.6.4-draft`)

> **Statut :** `DRAFT / CANDIDAT — NON RATIFIÉ PAR LA DIRECTION`  
> **Discipline :** `0$ PMU` (bibliothèque standard Python 3 uniquement, zéro dépendance tierce, zéro modification des dépôts scellés voisins)  
> **Avertissement normatif :** Ce dossier rassemble des contrôles techniques exécutables et un corpus documentaire candidat aligné sur ISO/IEC 42001:2023. Il ne constitue pas une certification ni une déclaration de conformité.  
> **Vérification du 2026-12-03 :** [VERIFICATION_REPORT.md](VERIFICATION_REPORT.md). Textes déplacés, non supprimés : [quarantine/README.md](quarantine/README.md). Brouillons à compléter, non approuvés : [complements_42001/README.md](complements_42001/README.md).

---

## 1. Composants principaux

- **Moteur d'autorité (`AUTH-01` & `AUTH-02`) :** [supela_auth_engine.py](supela_auth_engine.py) — non-amplification $A(C) \le \min A(P_{\text{req}})$, machine d'état explicite, recalcul du cône de dépendance, rétraction vers `SUSPENDUE` sans effacement historique, verrouillage `RLock`.
- **Cryptographie & PKI 3 niveaux :** [supela_p256.py](supela_p256.py) (ECDSA NIST P-256 RFC 6979 / BIP-62 low-S) et [supela_pki.py](supela_pki.py) (`ROOT -> RUNTIME -> EPHEMERAL`, CRL anti-rollback, exclusion dure des IA sur `human:ratify` et `RATIFIEE`).
- **Sidecar réseau loopback & porte d'intégrité :** [supela_sidecar.py](supela_sidecar.py) (`127.0.0.1` uniquement, routes `/proofs/signed`, `/pki/crl`, `/verify-event`, `/audit/integrity`), [audit_integrity_gate.py](audit_integrity_gate.py) et [run_sidecar_benchmark.py](run_sidecar_benchmark.py).
- **Horodatage RFC 3161 :** [rfc3161_anchor.py](rfc3161_anchor.py) — construction DER `TimeStampReq`, vérification `TimeStampResp` (`TSTInfo` + `imprint` + `nonce`) sur `bundle_sha256` et vérification locale reproductible.
- **Dépôt Zenodo & DOI :** [zenodo_deposit.py](zenodo_deposit.py) — export API Zenodo (`$env:ZENODO_TOKEN`) et injection de DOI officiel (`apply-doi`) dans `CITATION.cff`, `citation.bib` et `orcid_work_v3.json`.
- **Suites adversariales (`BREAK-01`..`05`) :** [test_break_01.py](test_break_01.py), [test_break_02.py](test_break_02.py), [test_break_03.py](test_break_03.py), [test_break_04.py](test_break_04.py), [test_break_05_network_integrity.py](test_break_05_network_integrity.py), [test_rfc3161_anchor.py](test_rfc3161_anchor.py), [test_zenodo_deposit.py](test_zenodo_deposit.py).
- **Corpus ISO/IEC 42001 et checklist locale (référence ISO 19011:2026, non vérifiée contre cette édition) :** [AIMS_SCOPE.md](AIMS_SCOPE.md), [ISO19011_AUDIT_CHECKLIST.md](ISO19011_AUDIT_CHECKLIST.md), [audit_register.jsonl](audit_register.jsonl), [SoA.json](SoA.json), [AI_RISK_METHOD.md](AI_RISK_METHOD.md), [DECLARATION_CONFORMITE_REDUITE.md](DECLARATION_CONFORMITE_REDUITE.md), [AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md](AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md).
- **Normalisation CTO & Contrats JSON Schema Draft 2020-12 (`v0.6.4-draft`) :** [aims_iso_validator.py](aims_iso_validator.py), [tpm_silicon_anchor.py](tpm_silicon_anchor.py), [schemas/](schemas/soa.schema.json), [SECURITY.md](SECURITY.md), [NOTICE](NOTICE), [pyproject.toml](pyproject.toml), [Makefile](Makefile), [verify_all.ps1](verify_all.ps1).

---

## 2. Vérification locale reproductible

```powershell
python -m compileall -q .
python aims_iso_validator.py --strict
python seal_aims_manifest.py --verify
python rfc3161_anchor.py verify
python tpm_silicon_anchor.py probe
python audit_integrity_gate.py --human-public-chain ..\supela_human_keys\human_pki_public_chain.json
python -m unittest discover -s . -p "test_*.py" -v
python run_break_02.py
python run_sidecar_benchmark.py
```

La même suite, `aims_iso_validator.py --strict` et `seal_aims_manifest.py --verify` tournent en CI (Linux Python 3.10/3.11/3.12 et Windows Python 3.12) via [.github/workflows/ci.yml](.github/workflows/ci.yml). `break_02_events.jsonl` et `sidecar_benchmark_report.json` sont des sorties de run non reproductibles : elles ne font pas partie du manifeste. L'historique des jetons RFC 3161 remplacés est dans [CHANGELOG.md](CHANGELOG.md).

---

## 3. Portes humaines & statut normatif (`25 PARTIAL`, `2 OPEN`, `0 COMPLIANT`)

1. **`AUD-5.1` & `AUD-9.3` (`PARTIAL`, signature locale présente) :** [GOVERNANCE_APPROVAL_RECORD.json](GOVERNANCE_APPROVAL_RECORD.json) porte le blob ECDSA P-256 de `Jean-François Gadbois` (`HUMAN-DIR-APPROVER-01`, réf. `PV-DIR-2026-12-01-JF-GADBOIS`, `signed_at_utc: 2026-12-01T16:24:05Z`) produit via [sign_governance_cli.py](sign_governance_cli.py). Les clés privées restent **hors du dépôt**. Le disclaimer a été corrigé dans `v0.6.2-draft` ; l'empreinte existante ne couvre pas ce nouveau texte. Aucune signature n'a été refaite ici. La chaîne publique n'est pas versionnée, donc la vérification cryptographique ne se rejoue pas depuis ce clone. Les clauses restent `PARTIAL`.
2. **`AUD-7.2` (`OPEN` — Justificatifs réels de compétence) :** [COMPETENCE_REGISTER.json](COMPETENCE_REGISTER.json) reste à `evidence_records: []` (`AWAITING_HUMAN_EVIDENCE`).
   ```powershell
   python sign_governance_cli.py add-competence --register-file COMPETENCE_REGISTER.json --role local_operator --person "Jean-François Gadbois" --credential "<titre>" --evidence-ref "<ref>"
   ```
3. **`AUD-9.2` (`OPEN` — Audit interne indépendant) :** transmettre [AUDIT_MANDATE_RFP_9_2.md](AUDIT_MANDATE_RFP_9_2.md) et [INTERNAL_AUDIT_PROGRAM.md](INTERNAL_AUDIT_PROGRAM.md) à un auditeur qualifié indépendant.

---

## 4. Provenance, Horodatage RFC 3161, ORCID & Zenodo

- **Auteur & ORCID :** Jean-François Gadbois (`Supela K Omega`) — ORCID [0009-0001-5361-6795](https://orcid.org/0009-0001-5361-6795)
- **Dépôt GitHub :** [gadboisjean1000-arch/supela-aims-audit](https://github.com/gadboisjean1000-arch/supela-aims-audit)
- **Fichiers de citation & archivage :** [CITATION.cff](CITATION.cff), [.zenodo.json](.zenodo.json), [citation.bib](citation.bib), [orcid_work_v3.json](orcid_work_v3.json), [LICENSE](LICENSE) (Apache-2.0)
- **Ancrage RFC 3161 :** [rfc3161_anchor.py](rfc3161_anchor.py) produit et vérifie `TIMESTAMP_RFC3161.tsr` et `TIMESTAMP_RFC3161.json` sur le `bundle_sha256` de [MANIFEST_AIMS.sha256.json](MANIFEST_AIMS.sha256.json).
