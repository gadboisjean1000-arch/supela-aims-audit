# Déclaration de conformité technique réduite — Supela AIMS (`v0.6.3-draft`)

> **Statut :** `DRAFT / CANDIDAT TECHNIQUE — NON CERTIFIÉ ISO, NON RATIFIÉ COMME SYSTÈME DE MANAGEMENT`  
> **Périmètre exact :** ce dépôt ([AIMS_SCOPE.md](AIMS_SCOPE.md))  
> **Source d'empreinte :** [MANIFEST_AIMS.sha256.json](MANIFEST_AIMS.sha256.json) (`python seal_aims_manifest.py --verify`)

---

## 1. Ce qui est techniquement établi (périmètre local uniquement)

Contrôles techniques de ce dépôt (Python 3, paquet `cryptography` épinglé, `0$ PMU`). L'ancienne phrase « bibliothèque standard » est dans [Q-039](quarantine/Q-039.md). La CI GitHub Actions les rejoue sur Python 3.10, 3.11 et 3.12. L'observation Python 3.15.2 est dans [Q-031](quarantine/Q-031.md) (NON_VERIFIABLE). Elle n'est pas un prérequis du lot.
- **Gouvernance d'autorité (`AUTH-01` / `AUTH-02`) :** non-amplification fail-closed $A(C) \le \min A(P_{\text{req}})$, graphe d'états explicite, recalcul du cône de dépendance et rétraction dynamique vers `SUSPENDUE` sans effacement historique ([supela_auth_engine.py](supela_auth_engine.py)).
- **Cryptographie & PKI locale :** signatures ECDSA NIST P-256 (RFC 6979, BIP-62 *low-S*), PKI à 3 niveaux (`ROOT -> RUNTIME -> EPHEMERAL`), CRL anti-rollback et exclusion dure des IA de toute ratification humaine ([supela_p256.py](supela_p256.py), [supela_pki.py](supela_pki.py)).
- **Exposition réseau loopback & porte d'intégrité :** sidecar HTTP `127.0.0.1` avec persistance SQLite WAL anti-*split-brain*, révocation auto sur CRL (`POST /pki/crl`) et porte fail-closed (`GET /audit/integrity`, [audit_integrity_gate.py](audit_integrity_gate.py)).
- **Vérifications exécutables :** 63 méthodes de test (`test_break_01` 8, `test_break_02` 7, `test_break_03` 5, `test_break_04` 8, `test_break_05` 5, `test_sidecar` 3, `test_sign_governance_cli` 2, `test_audit_register` 11, `test_rfc3161_anchor` 5, `test_zenodo_deposit` 4, `test_p256_library` 5). Le critère est `python -m unittest discover -s . -p "test_*.py" -v` puis `python seal_aims_manifest.py --verify`. Aucun compte de réussite d'un poste Windows n'est figé ici.

---

## 2. Non-revendications explicites (hors périmètre / non acquis)

La présente déclaration réduite **ne revendique pas** :
- la certification ni la conformité globale à **ISO/IEC 42001:2023** (`0` clause `CLOSED`, `0` clause `COMPLIANT` dans [audit_register.jsonl](audit_register.jsonl) : **`25 PARTIAL`**, **`2 OPEN`**) ;
- un déploiement HSM, mTLS d'entreprise ou cluster multi-nœuds distribué ;
- l'intégration des artefacts externes OneDrive / Cowork (`Espace C`).

---

## 3. Portes humaines signées vs demeurant `OPEN`

- **`AUD-5.1` & `AUD-9.3` (`PARTIAL`, non `CLOSED`) :** [GOVERNANCE_APPROVAL_RECORD.json](GOVERNANCE_APPROVAL_RECORD.json) contient le blob de signature ECDSA de **Jean-François Gadbois** (`HUMAN-DIR-APPROVER-01`, `PV-DIR-2026-12-01-JF-GADBOIS`, `signed_at_utc` `2026-12-01T16:24:05Z`). Le disclaimer a été aligné sur ce fait. Cette empreinte a été calculée sur l'ancien disclaimer et ne couvre pas le nouveau texte : aucune nouvelle signature n'a été créée dans ce lot. La chaîne publique n'est pas dans le dépôt, donc `APPROVAL_VALID` ne peut pas être reproduit ici.
- **Porte réseau [audit_integrity_gate.py](audit_integrity_gate.py) :** `production_authorized` reste faux (`BLOCKED_AWAITING_HUMAN_GATES` dès que le manifeste est valide) tant que les portes suivantes ne sont pas franchies :
  1. **`AUD-7.2`** : saisie de justificatifs humains réels dans [COMPETENCE_REGISTER.json](COMPETENCE_REGISTER.json) (`evidence_records` est vide).
  2. **`AUD-9.2`** : exécution et rapport signé d'un auditeur indépendant selon [INTERNAL_AUDIT_PROGRAM.md](INTERNAL_AUDIT_PROGRAM.md) et [ISO19011_AUDIT_CHECKLIST.md](ISO19011_AUDIT_CHECKLIST.md).
  3. **Chaîne publique** : `human_pki_public_chain.json` est hors dépôt, donc `human_approval_verified` reste faux (`HUMAN_TRUST_ANCHOR_MISSING`).
