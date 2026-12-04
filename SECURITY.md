# Security Policy — Supela AIMS Audit (`supela-aims-audit`)

## 1. Scope & Normative Disclaimer

This repository contains the **Supela AIMS Audit Pack** (`v0.6.4-draft`, status `DRAFT_CANDIDATE_UNRATIFIED`) aligned with **ISO/IEC 42001:2023** and **ISO 19011:2026**. It is an engineering and audit-evidence package, **not** an accredited ISO certification.

## 2. Threat Model & Hard Boundaries (`0$ PMU`, Fail-Closed)

- **Private keys strictly excluded from repository:** Human signing keys (e.g. `human_pki_private.json`) and any PKI private bundles MUST remain outside the Git working tree (e.g. `../supela_human_keys/`). `sign_governance_cli.py` refuses storing private keys inside the repository by default, and `aims_iso_validator.py --strict` fails closed if any `BEGIN ... PRIVATE KEY` header or credential token (`ghp_`, `gho_`, `github_pat_`) is detected.
- **Authority non-amplification (`SUPELA-AUTH-01` / `AUTH-02`):** Authority propagation satisfies $A(C) \le \min A(P_{\text{req}})$. AI agents are explicitly blocked from `human:ratify` and `RATIFIEE` transitions (`AUTHORITY_MATRIX.json`, `supela_pki.py`).
- **Loopback-only sidecar:** `supela_sidecar.py` binds exclusively to `127.0.0.1` (loopback). It is not hardened for direct public internet exposure without an external TLS/OIDC reverse proxy.
- **RFC 3161 verification boundary:** `rfc3161_anchor.py verify` checks the DER `TimeStampResp` structure, `TSTInfo` `messageImprint` against `MANIFEST_AIMS.sha256.json` (`bundle_sha256`), and the cryptographic `nonce`. Offline CMS signature-chain verification is explicitly marked `cms_signature_verified: false` (`RFC3161_IMPRINT_AND_NONCE_VERIFIED_CMS_CHAIN_OFFLINE_UNCHECKED`).
- **Hardware TPM 2.0 boundary:** `tpm_silicon_anchor.py` reports `hardware_bound: false` and `q_verdict: "INCONNU"` unless a real hardware quote passes `tpm2_checkquote` with exit code `0`. Software-only runs never fabricate hardware attestation.

## 3. Supported Versions

| Version | Status | Security & Integrity Checks |
|---|---|---|
| `v0.6.4-draft` | Active draft candidate | `aims_iso_validator.py --strict`, `seal_aims_manifest.py --verify`, `rfc3161_anchor.py verify`, `unittest` |
| `< v0.6.4-draft` | Superseded (see `CHANGELOG.md`) | Historical tokens preserved in Git history |

## 4. Reporting a Vulnerability

Please report security issues privately to the sovereign maintainer **Jean-François Gadbois** (GitHub: `@gadboisjean1000-arch`, ORCID `0009-0001-5361-6795`) via GitHub Security Advisories on `gadboisjean1000-arch/supela-aims-audit`. Do **not** include private keys, tokens, or unredacted sensitive artifacts in public issues.
