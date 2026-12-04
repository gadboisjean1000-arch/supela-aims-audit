# Demande de Mandat d'Audit Interne Indépendant — Clause 9.2 (ISO/IEC 42001:2023)

> **Usage :** Modèle de courriel et cahier des charges technique prêts à transmettre à un auditeur indépendant qualifié (*ISO/IEC 42001 Lead Auditor* / ISO 19011:2026, Québec / Canada).

---

## 1. Modèle de message de prise de contact

**Objet :** Demande de soumission — Audit interne indépendant ISO/IEC 42001:2023 (Clause 9.2) — Passerelle de gouvernance IA Supela

Bonjour,

Dans le cadre de la mise en place d'un Système de Management de l'Intelligence Artificielle (SMIA / AIMS) pour une passerelle technique de contrôle d'autorité d'agents IA (**Projet Supela**), nous souhaitons mandater un **auditeur interne indépendant** qualifié (*ISO/IEC 42001 Lead Auditor*, selon les lignes directrices ISO 19011:2026) afin de réaliser l'audit prévu à la **clause 9.2**.

Afin de préserver l'impartialité exigée par les référentiels d'accréditation (CCN / SCC, ANAB), nous confirmons que l'auditeur mandaté n'a participé ni à la conception du code ni à l'élaboration de la documentation, et restera distinct de l'organisme de certification tierce partie ultérieur.

### Périmètre technique et documentaire soumis à l'audit
- **Périmètre exact :** `AIMS_SCOPE.md` (`SUPELA-AIMS-SCOPE-001`, délimitation `IN-SCOPE` / `OUT-OF-SCOPE`).
- **Architecture examinée :**
  - Moteur de contrôle fail-closed `SUPELA-AUTH-01` (non-amplification d'autorité) et `SUPELA-AUTH-02` (rétraction dynamique sans effacement historique) en Python 3 stdlib ;
  - Signatures cryptographiques ECDSA NIST P-256 (RFC 6979, low-S), PKI locale à 3 niveaux et CRL anti-rollback ;
  - Sidecar HTTP loopback (`127.0.0.1`) avec journalisation SQLite WAL ;
  - Corpus documentaire ISO/IEC 42001 (clauses 4.1 à 10.2 : contexte, parties intéressées, matrice d'autorités, politique IA, méthode de risques, Déclaration d'Applicabilité `SoA.json`, plan de traitement, évaluation d'impact `AIA-001`, registre d'audit JSONL).
- **Reproductibilité :** le lot complet est scellé par empreintes SHA-256 (`MANIFEST_AIMS.sha256.json`) et accompagné de bancs adversariaux reproductibles (`BREAK-01` à `BREAK-04`, tests de charge sidecar).

### Livrable attendu
1. Vérification indépendante de l'intégrité du lot scellé et ré-exécution de l'échantillon de tests prévu à `INTERNAL_AUDIT_PROGRAM.md`.
2. Constats documentés sur les clauses 4.1 à 10.2 (incluant la vérification des approbations humaines et du registre de compétences).
3. Rapport d'audit interne daté et signé permettant de qualifier honnêtement l'entrée `AUD-9.2` dans `audit_register.jsonl`.

Merci de nous indiquer vos disponibilités, votre attestation d'impartialité et une estimation d'effort pour cette revue initiale.

Cordialement,  
Jean-François Gadbois  
Projet Supela

---

## 2. Pièces à joindre à l'envoi

- `AIMS_SCOPE.md`
- `INTERNAL_AUDIT_PROGRAM.md`
- `audit_register.jsonl`
- `MANIFEST_AIMS.sha256.json`
- `SoA.json` et `AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md`

---

## 3. English Outreach Version (Corrected for Epistemic Accuracy)

**Subject:** Request for Independent Internal Audit (ISO/IEC 42001:2023 Clause 9.2) — Supela AIMS (`v0.6.4-draft`)

Dear [Auditor Name],

I am contacting you regarding an independent internal audit engagement for our AI governance framework, **Supela**, in accordance with **ISO/IEC 42001:2023 Clause 9.2 (Internal Audit)** and ISO 19011:2026 impartiality requirements.

**Project Context:**
- **Framework:** Supela AIMS (Artificial Intelligence Management System) — technical AI agent authority gateway
- **Current Version:** `v0.6.4-draft` (`DRAFT_CANDIDATE_UNRATIFIED`, not an ISO certification). The withdrawn `v0.5.0-draft` sentence is in [Q-010](quarantine/Q-010.md).
- **Technical Posture:** `AUTH-01`/`AUTH-02` fail-closed authority engine, ECDSA NIST P-256 signatures, 3-tier local PKI + anti-rollback CRL, loopback HTTP sidecar with SQLite WAL, and adversarial test suites (`BREAK-01`..`04`)
- **Key Directory:** `supela_aims_audit/` (isolated, sealed by SHA-256 manifest)

**Specific Audit Requirement:**
- **Clause:** ISO/IEC 42001:2023 Clause 9.2 (Internal Audit)
- **Objective:** Independent readiness and gap assessment. No ISO conformance is claimed. The register has 27 clauses: 25 `PARTIAL`, 2 `OPEN` (`AUD-7.2`, `AUD-9.2`). `AUD-5.1` and `AUD-9.3` are `PARTIAL`. The withdrawn count is in [Q-010](quarantine/Q-010.md).
- **Deliverables Sought:** Independent internal audit report with findings, non-conformities, and readiness recommendations

**Prepared Materials (Ready for Review):**
1. **Sealed audit package:** `MANIFEST_AIMS.sha256.json` with reproducible `seal_aims_manifest.py --verify`
2. **Executable test & benchmark suites:** `BREAK-01`..`04`, HTTP sidecar concurrency/latency benchmark, and audit register checks
3. **Governance & risk artifacts:** `AIMS_SCOPE.md`, `AI_POLICY.md`, `AI_RISK_METHOD.md`, `SoA.json`, `RISK_TREATMENT.json`, `AI_IMPACT_ASSESSMENTS/AIA-001-SUPELA-GATEWAY.md`, `INTERNAL_AUDIT_PROGRAM.md`
4. **Epistemic transparency:** `AUD-7.2` and `AUD-9.2` remain `OPEN`. `AUD-5.1` and `AUD-9.3` are `PARTIAL`: a local signature blob dated 2026-12-01 exists, it does not close those clauses, and the public key chain is not in this repository. Sentences that called all four `OPEN` are in [Q-010](quarantine/Q-010.md).

I would appreciate learning about your availability, independence confirmation, audit methodology, and fee structure for this engagement.

Best regards,  
Jean-François Gadbois  
Projet Supela
