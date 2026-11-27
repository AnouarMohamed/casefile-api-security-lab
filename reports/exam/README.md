# Preuves de l’édition Casefile

Ce dossier contient un instantané généré par le [workflow GitHub Actions réussi du 27 novembre 2026](https://github.com/AnouarMohamed/casefile-api-security-lab/actions/runs/46025903128), pour le commit `fbb40b0e501ba9cbd7ea644eb9766d1043b918e4`. Les fichiers ont été téléchargés depuis son artefact `casefile-exam-evidence` ; les six empreintes de `manifest.json` ont été vérifiées avant leur inclusion dans le dépôt.

| Fichier | Rôle |
| --- | --- |
| [`evidence.json`](evidence.json) | Réponses HTTP observées et résultat des 25 attentes |
| [`report.html`](report.html) | Comparaison avant/après lisible dans un navigateur |
| [`report.png`](report.png) | Capture réelle du rapport, réalisée par Chromium |
| [`openapi.png`](openapi.png) | Capture réelle de la documentation OpenAPI |
| [`bruno-before.json`](bruno-before.json) | Résumé assaini des 12 requêtes Bruno sur l’API vulnérable |
| [`bruno-after.json`](bruno-after.json) | Résumé assaini des 12 requêtes Bruno sur l’API corrigée |
| [`manifest.json`](manifest.json) | Commit source, version Chromium et SHA-256 des six fichiers précédents |

La dernière exécution du [workflow](https://github.com/AnouarMohamed/casefile-api-security-lab/actions/workflows/exam.yml) fournit les preuves correspondant au commit le plus récent. Pour générer un nouveau jeu de preuves localement : `nix develop --command bash exam/reproduce.sh` depuis la racine du dépôt. Le script remplace les fichiers de ce dossier.

La [release v1.0.0](https://github.com/AnouarMohamed/casefile-api-security-lab/releases/tag/v1.0.0) fournit aussi une archive de preuves générée sur son tag. Elle accompagne les deux packages GHCR versionnés et les digests inscrits dans les notes de release.
