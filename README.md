# Casefile · Sécurisation d’une API REST

[![Reproduction GitHub Actions](https://github.com/AnouarMohamed/casefile-api-security-lab/actions/workflows/exam.yml/badge.svg)](https://github.com/AnouarMohamed/casefile-api-security-lab/actions/workflows/exam.yml)

**Sujet :** Analyse et sécurisation d’une API REST vulnérable.

**Livrable actif :** API Python/FastAPI, deux politiques avant/après, Docker Compose, collection Bruno, environnement Nix et preuves vérifiables en CI.

Casefile met en scène quatre identités et 120 rapports d’incident **synthétiques**. Deux conteneurs exposent le même contrat API sur des bases SQLite séparées : la version vulnérable sur `127.0.0.1:18080`, la version corrigée sur `127.0.0.1:18081`. La comparaison vérifie les refus attendus **et** la conservation des accès légitimes.

![Capture réelle du rapport de comparaison](reports/exam/report.png)

## Résultats observés

| Cas | Avant | Après |
| --- | --- | --- |
| F01 · Lecture d’un rapport privé | Accès permis | Accès refusé |
| F02 · Export administratif | Accès permis | Accès refusé |
| F03 · Changement de rôle par le profil | Rôle modifié | Rôle conservé |
| F04 · Écriture par un relecteur en lecture seule | Titre modifié | Écriture refusée |
| F05 · Exposition du hash de mot de passe | Champ présent | Champ absent |
| F06 · Taille de page excessive | 120 résultats | 50 résultats au maximum |

Le comparateur a validé **25 attentes sur 25** ; Bruno a validé **12 requêtes sur 12** dans chaque environnement. Les résultats détaillés figurent dans [les réponses enregistrées](reports/exam/evidence.json), [le rapport HTML](reports/exam/report.html) et [le rapport d’analyse en français](exam/REPORT-FR.md). Le [workflow GitHub Actions](.github/workflows/exam.yml) reconstruit le laboratoire et publie ses propres preuves comme artefact.

## Version publiée et images GHCR

La [dernière release](https://github.com/AnouarMohamed/casefile-api-security-lab/releases/latest) joint le dossier de preuves et référence les digests immuables des deux images. Le [workflow de publication](.github/workflows/release.yml) vérifie le tag, publie les images, les télécharge depuis GHCR et relance la comparaison avant de créer la release.

| API | Image versionnée |
| --- | --- |
| Vulnérable | `ghcr.io/anouarmohamed/casefile-api-before:1.0.0` |
| Corrigée | `ghcr.io/anouarmohamed/casefile-api-after:1.0.0` |

La commande `CASEFILE_VERSION=1.0.0 docker compose -f exam/compose.release.yaml up --pull always --wait -d` lance les deux images publiées sur la boucle locale. Voir le [guide technique](exam/README.md#images-publiées-sur-ghcr) pour vérifier les packages et arrêter les services.

## Reproduire depuis un clone propre

Prérequis : Nix avec les flakes activés et un démon Docker accessible. Depuis la racine du dépôt :

```bash
nix flake check
nix develop --command bash exam/reproduce.sh
```

Sans Nix, utiliser `bash exam/reproduce.sh` avec Docker Compose, Python 3, Node.js et npm installés. Le script remet à zéro **les deux volumes Casefile**, reconstruit les services, exécute le comparateur puis Bruno, capture les pages avec Chromium et calcule les empreintes SHA-256. Il échoue dès qu’une vérification ou une capture échoue.

## Parcours de présentation

1. Lire la [méthode et la matrice d’accès](exam/README.md).
2. Présenter les six constats et corrections du [rapport d’analyse](exam/REPORT-FR.md).
3. Ouvrir [le rapport visuel](reports/exam/report.html) et [la capture OpenAPI](reports/exam/openapi.png), puis montrer les [requêtes Bruno](exam/bruno/).
4. Montrer [les données JSON](reports/exam/evidence.json), [les résultats Bruno avant](reports/exam/bruno-before.json), [les résultats Bruno après](reports/exam/bruno-after.json) et [le manifeste SHA-256](reports/exam/manifest.json).
5. Suivre le [guide de soutenance](exam/DEFENSE-FR.md) et ouvrir la dernière exécution du [workflow CI](https://github.com/AnouarMohamed/casefile-api-security-lab/actions/workflows/exam.yml) pour récupérer l’artefact de preuve correspondant au commit présenté.

## Structure du dépôt

| Chemin | Contenu |
| --- | --- |
| [`exam/`](exam/) | API, Docker, Bruno, comparateur, scripts et documentation de l’édition présentée |
| [`reports/exam/`](reports/exam/) | Instantané des preuves HTTP, captures réelles et manifeste |
| [`flake.nix`](flake.nix) et [`flake.lock`](flake.lock) | Environnement de développement Nix verrouillé |
| [`.github/workflows/exam.yml`](.github/workflows/exam.yml) | Reproduction automatique et dépôt des preuves |
| [`.github/workflows/release.yml`](.github/workflows/release.yml) | Publication versionnée des deux images et de la release |
| [`archive/rust-notes-prototype/`](archive/rust-notes-prototype/) | Prototype Rust antérieur, conservé comme historique de conception |

L’édition Python de `exam/` est le livrable évalué. Les documents du prototype Rust archivé décrivent un autre périmètre et ne servent pas de preuve pour les résultats ci-dessus. Les limites techniques de l’édition présentée sont détaillées dans le [rapport](exam/REPORT-FR.md#interprétation-et-limites).
