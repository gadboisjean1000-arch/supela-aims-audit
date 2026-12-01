# Déclaration de conformité technique réduite — Supela AIMS (`v0.6.0-draft`)

> **Statut :** `DRAFT / CANDIDAT TECHNIQUE — APPROUVÉ EN LOCAL (NON CERTIFIÉ ISO)`  
> **Périmètre exact :** `C:\Users\Group\.gemini\antigravity\scratch\supela_aims_audit` ([AIMS_SCOPE.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/AIMS_SCOPE.md))  
> **Source d'empreinte :** [MANIFEST_AIMS.sha256.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/MANIFEST_AIMS.sha256.json) (`python seal_aims_manifest.py --verify`)

---

## 1. Ce qui est techniquement établi (périmètre local uniquement)

Dans l'environnement local Windows (`Python 3.15.2`, bibliothèque standard uniquement, `0$ PMU`) :
- **Gouvernance d'autorité (`AUTH-01` / `AUTH-02`) :** non-amplification fail-closed $A(C) \le \min A(P_{\text{req}})$, graphe d'états explicite, recalcul du cône de dépendance et rétraction dynamique vers `SUSPENDUE` sans effacement historique ([supela_auth_engine.py](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/supela_auth_engine.py)).
- **Cryptographie & PKI locale :** signatures ECDSA NIST P-256 (RFC 6979, BIP-62 *low-S*), PKI à 3 niveaux (`ROOT -> RUNTIME -> EPHEMERAL`), CRL anti-rollback et exclusion dure des IA de toute ratification humaine ([supela_p256.py](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/supela_p256.py), [supela_pki.py](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/supela_pki.py)).
- **Exposition réseau loopback & porte d'intégrité :** sidecar HTTP `127.0.0.1` avec persistance SQLite WAL anti-*split-brain*, révocation auto sur CRL (`POST /pki/crl`) et porte fail-closed (`GET /audit/integrity`, [audit_integrity_gate.py](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/audit_integrity_gate.py)).
- **Vérifications exécutées localement :** `BREAK-01` (`8/8`), `BREAK-02` (`7/7` tests + `7/7` scénarios / `62` événements signés), `BREAK-03` (`5/5`), `BREAK-04` (`8/8`), `BREAK-05` (`5/5`), `sidecar` (`3/3` + banc de charge `120` req. / `8` threads sans erreur), `sign_governance_cli` (`2/2`) et `audit_register` (`10/10`).

---

## 2. Non-revendications explicites (hors périmètre / non acquis)

La présente déclaration réduite **ne revendique pas** :
- la certification ni la conformité globale à **ISO/IEC 42001:2023** (`0` clause `CLOSED`, `0` clause `COMPLIANT` dans [audit_register.jsonl](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/audit_register.jsonl) : **`25 PARTIAL`**, **`2 OPEN`**) ;
- un déploiement HSM, mTLS d'entreprise ou cluster multi-nœuds distribué ;
- l'intégration des artefacts externes OneDrive / Cowork (`Espace C`).

---

## 3. Portes humaines signées vs demeurant `OPEN`

- **`AUD-5.1` & `AUD-9.3` (Signés localement → `PARTIAL`) :** [GOVERNANCE_APPROVAL_RECORD.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/GOVERNANCE_APPROVAL_RECORD.json) signé par **Jean-François Gadbois** (`HUMAN-DIR-APPROVER-01`, `PV-DIR-2026-12-01-JF-GADBOIS`) et vérifié cryptographiquement par ECDSA NIST P-256 (`APPROVAL_VALID`).
- **Porte réseau [audit_integrity_gate.py](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/audit_integrity_gate.py) :** retourne **`BLOCKED_AWAITING_HUMAN_GATES`** (`production_authorized = false`) tant que les 2 portes humaines suivantes restent `OPEN` :
  1. **`AUD-7.2`** : saisie de justificatifs humains réels dans [COMPETENCE_REGISTER.json](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/COMPETENCE_REGISTER.json).
  2. **`AUD-9.2`** : exécution et rapport signé d'un auditeur indépendant selon [INTERNAL_AUDIT_PROGRAM.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/INTERNAL_AUDIT_PROGRAM.md) et [ISO19011_AUDIT_CHECKLIST.md](file:///C:/Users/Group/.gemini/antigravity/scratch/supela_aims_audit/ISO19011_AUDIT_CHECKLIST.md).
