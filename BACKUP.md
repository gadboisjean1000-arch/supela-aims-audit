# Sauvegarde du dépôt

Objectif seulement : en convergence vers ISO/IEC 27001:2022 A.8.13 et ITSG-33 / NIST SP 800-53 CP-9. Ce fichier ne constate aucune certification et aucune conformité.

## Règles

- Le workflow `.github/workflows/backup.yml` doit produire un bundle Git de toutes les références présentes dans le clone et le fichier `sha256sum` de ce bundle.
- Le même job doit essayer la restauration : `git bundle verify`, `git clone` du bundle, puis comparaison du `HEAD` restauré avec le `HEAD` du clone d'origine et avec `GITHUB_SHA`.
- Le job doit déposer le bundle et l'empreinte comme artefact GitHub Actions, conservation 90 jours.
- Cette copie doit rester décrite comme une copie sur l'infrastructure GitHub, le même fournisseur que le dépôt.
- Cette copie ne doit pas être présentée comme une sauvegarde hors site.
- Cette copie ne doit pas être présentée comme chiffrée au repos en dehors de GitHub.
- Une copie hors site, chiffrée, sous la maîtrise du propriétaire, doit encore être décidée par le propriétaire. Elle n'existe pas dans ce dépôt.

## Ce qui est exécuté

Le workflow part sur `push`, `pull_request`, `workflow_dispatch` et chaque lundi à 07:23 UTC. Le cron hebdomadaire n'a pas encore été observé au moment de l'ajout du fichier.
