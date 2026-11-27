# Casefile · Édition présentée à l’examen

[← Présentation du dépôt](../README.md) · [Rapport d’analyse](REPORT-FR.md) · [Guide de soutenance](DEFENSE-FR.md) · [Preuves](../reports/exam/)

**Sujet :** Analyse et sécurisation d’une API REST vulnérable.

Cette étude exécutable associe Python/FastAPI, Docker Compose, Bruno, Nix et GitHub Actions. Les quatre utilisateurs, les 120 rapports et leurs identifiants sont synthétiques. Les deux services disposent de volumes SQLite séparés : la version vulnérable utilise le port `18080`, la version corrigée le port `18081`.

## Reproduction depuis un clone propre

Avec Nix et un démon Docker accessible, lancer depuis la racine du dépôt :

```bash
nix flake check
nix develop --command bash exam/reproduce.sh
```

Sans Nix, installer Docker Compose, Python 3, Node.js et npm, puis lancer `bash exam/reproduce.sh`. Le comparateur utilise uniquement la bibliothèque standard Python sur l’hôte. Le script installe les paquets Node de `exam/package-lock.json`. Playwright télécharge Chromium lors du premier lancement si `CHROMIUM_PATH` n’est pas défini.

Le script supprime les deux volumes nommés du laboratoire, reconstruit les services, attend leur état sain, exécute les mêmes cas sur les deux versions, lance Bruno dans les deux environnements, prend deux captures de navigateur et écrit un manifeste SHA-256. Il retourne un code non nul si une vérification ou une capture échoue. Les fichiers générés se trouvent dans [`reports/exam/`](../reports/exam/) ; ouvrir `report.html` dans un navigateur.

Le `flake.lock` de la racine fixe les outils Nix ; le Dockerfile fixe l’image Python par digest ; `requirements.lock` fixe et hache les paquets Python ; `package-lock.json` fixe les paquets Node. Le [workflow GitHub Actions](../.github/workflows/exam.yml) exécute la même commande et publie les preuves.

Ouvrir [`exam/bruno/`](bruno/) dans Bruno, sélectionner `Before` ou `After`, puis exécuter la collection dans l’ordre. Chaque environnement contient ses résultats attendus. Le comparateur Python ajoute les vérifications du propriétaire, du relecteur, de l’administrateur, de l’état enregistré et du journal d’audit.

`bash exam/run-bruno.sh` lance les deux environnements avec Bruno CLI 4.4.0 et écrit des résumés assainis sans mots de passe ni jetons. `bash exam/run.sh` exécute seulement Docker et la comparaison Python.

## Images publiées sur GHCR

La [release v1.0.0](https://github.com/AnouarMohamed/casefile-api-security-lab/releases/tag/v1.0.0) associe les images `before` et `after` au code source et joint le jeu de preuves. Les images portent également les tags `latest`, mais le tag de version est préférable pour reproduire exactement une publication.

```bash
docker pull ghcr.io/anouarmohamed/casefile-api-before:1.0.0
docker pull ghcr.io/anouarmohamed/casefile-api-after:1.0.0
docker compose -f exam/compose.yaml down
CASEFILE_VERSION=1.0.0 docker compose -f exam/compose.release.yaml up --pull always --wait -d
python3 exam/compare.py
docker compose -f exam/compose.release.yaml down --volumes
```

Les images définissent chacune leur propre `LAB_MODE` et stockent leurs données dans `/data`. Le fichier [`compose.release.yaml`](compose.release.yaml) fournit des volumes séparés, limite les ports à `127.0.0.1` et utilise les contrôles de santé intégrés aux images. Le [workflow de release](../.github/workflows/release.yml) exécute aussi la comparaison sur les images retéléchargées depuis GHCR.

## Matrice d’accès attendue après correction

| Identité | Lire R-001 | Modifier R-001 | Export admin | Modifier sa bio | Modifier son rôle |
| --- | --- | --- | --- | --- | --- |
| Alice, propriétaire | Oui | Oui | Non | Oui | Non |
| Bob, relecteur | Oui | Non | Non | Oui | Non |
| Eve, enquêtrice sans droit | Non | Non | Non | Oui | Non |
| Administrateur | Aucun droit automatique | Non | Oui | Oui | Non |

La version vulnérable démontre six défauts : lecture et écriture non autorisées, export administratif accessible, changement de rôle depuis le profil, exposition du hash de mot de passe et absence de plafond de pagination. La version corrigée applique la matrice. Le comparateur vérifie les accès interdits **et** les opérations légitimes, y compris les changements réellement enregistrés. Un endpoint réservé à l’administrateur permet de vérifier les événements d’audit des refus.

## Fichiers à connaître

| Fichier | Rôle |
| --- | --- |
| [`app.py`](app.py) | Implémentation des deux politiques via `LAB_MODE` |
| [`compare.py`](compare.py) | Requêtes HTTP, critères et rapport avant/après |
| [`bruno/`](bruno/) | Collection API avec environnements `Before` et `After` |
| [`compose.yaml`](compose.yaml) | Deux services isolés, contrôles de santé et ports sur la boucle locale |
| [`compose.release.yaml`](compose.release.yaml) | Démarrage des deux images publiées sur GHCR |
| [`PLAN.md`](PLAN.md) | Objectif et critères d’acceptation |
| [`reproduce.sh`](reproduce.sh) | Parcours complet exécuté localement et en CI |
| [`capture.mjs`](capture.mjs) | Captures réelles Chromium et manifeste de preuves |

## Démonstration devant le jury

1. Expliquer la matrice d’accès et montrer les deux conteneurs sains.
2. Exécuter la collection Bruno dans `Before`, puis dans `After`.
3. Montrer qu’Alice et Bob lisent toujours R-001, qu’Alice peut le modifier et que l’administrateur peut exporter l’index.
4. Ouvrir le rapport HTML et les réponses JSON, puis montrer les contrôles d’autorisation dans `app.py`.
5. Expliquer le cas F03 : le comparateur relit le profil après la requête pour vérifier le rôle effectivement enregistré.

Le [prototype Rust antérieur](../archive/rust-notes-prototype/) est conservé comme historique. Ses résultats prévus ne constituent pas des preuves pour cette édition Python.
