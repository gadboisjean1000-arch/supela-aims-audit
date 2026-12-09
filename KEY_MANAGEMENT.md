# Gestion des clés

Objectif seulement : en convergence vers ISO/IEC 27001:2022 A.8.24 et ITSG-33 / NIST SP 800-53 SC-12. Ce fichier ne constate aucune certification. Il ne crée aucune approbation humaine et aucune signature.

## Génération

- Une paire d'exécution doit être produite par `generate_p256_keypair` : scalaire aléatoire `secrets.randbelow`, point public dérivé par `cryptography` sur NIST P-256.
- Une signature doit être déterministe au sens de RFC 6979, puis réduite en low-S (BIP-62), comme le décrit `supela_p256.py`.
- Si `deterministic_signing` n'est pas disponible ou ne reproduit pas le vecteur RFC 6979 A.2.5, le nonce `k` doit être repris uniquement de `quarantine/supela_p256.py` (`_rfc6979_generate_k`). La multiplication de point ne doit pas revenir à l'arithmétique maison.
- Le chemin retenu doit pouvoir être lu par `cryptography_runtime()`. Il ne doit pas être décrit comme un module FIPS.

## Stockage

- Une clé privée ne doit pas être enregistrée dans ce dépôt. `sign_governance_cli.py` doit refuser un trousseau privé dont le chemin est à l'intérieur du dépôt, sauf le drapeau explicite réservé aux tests.
- Les motifs `.gitignore` `*private*`, `*.key`, `*.pem` et `supela_human_keys/` doivent rester en place.
- La chaîne publique humaine n'est pas dans le dépôt. Ce fichier ne doit pas inventer son empreinte ni une vérification de `GOVERNANCE_APPROVAL_RECORD.json`.

## Rotation

- Aucune période de rotation n'est décidée. Le propriétaire doit la fixer hors de ce fichier.
- Ce fichier ne doit pas être lu comme cette décision.

## Révocation

- Le code de `supela_pki.py` doit rejeter un retour arrière de CRL. C'est un comportement de code, pas une révocation déjà opérée de la clé humaine du 2026-12-01.
- Aucune révocation de `HUMAN-DIR-APPROVER-01` ne doit être déclarée ici : elle n'a pas été faite dans ce dépôt.

## Ce qui n'est pas fait

- Pas de HSM, pas de KMS, pas de contrôle dual.
- Pas de calendrier de rotation approuvé.
- Pas de copie hors site des trousseaux.
- Pas de nouvelle signature humaine. Le blob `human_signature_b64` déjà commis ne se revérifie pas sans la chaîne publique absente.
