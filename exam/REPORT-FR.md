# Analyse et sécurisation de l'API Casefile

## Résumé

Casefile est une API REST Python qui gère des rapports d'incident synthétiques. Deux conteneurs exécutent le même contrat avec des politiques distinctes. Le service `before` expose volontairement six défauts. Le service `after` applique les contrôles correspondants. Les données et les identités sont locales au laboratoire.

Une exécution complète produit des réponses HTTP enregistrées, une matrice avant/après, des résultats Bruno, deux captures de navigateur et un manifeste SHA-256. Le script échoue si une réponse ou un état stocké contredit l'attente. Le rapport de la dernière exécution se trouve dans [report.html](../reports/exam/report.html).

La dernière exécution locale a validé **25 attentes sur 25** dans le comparateur et **12 tests sur 12** dans chacun des deux environnements Bruno. Ces nombres correspondent aux données enregistrées dans [evidence.json](../reports/exam/evidence.json) et les deux résumés Bruno.

## Contexte et frontières

Alice est propriétaire des 120 rapports initiaux. Bob possède un droit de lecture sur R-001. Eve est une enquêtrice sans droit sur R-001. Le compte `admin` peut consulter l'index administratif. Le service `after` doit conserver ces usages tout en refusant les opérations non autorisées.

```mermaid
flowchart LR
  Client[Bruno et comparateur] --> Before[API before :18080]
  Client --> After[API after :18081]
  Before --> DB1[(SQLite avant)]
  After --> DB2[(SQLite après)]
```

Les ports Docker sont publiés sur `127.0.0.1`. Les deux volumes SQLite sont séparés et réinitialisés par `exam/run.sh`. Les quatre identités et les rapports sont créés par `seed()` dans [app.py](app.py).

## Méthode

Le comparateur [compare.py](compare.py) s'authentifie comme chaque identité, restaure le titre initial de R-001, puis envoie les mêmes requêtes aux deux services. Il vérifie les codes HTTP, les champs retournés et les états enregistrés après modification. Des parcours positifs vérifient la lecture d'Alice et Bob, l'édition d'Alice, l'export administrateur, la mise à jour du profil et une page de taille normale.

La collection [Bruno](bruno/) répète les six cas principaux et des appels de préparation. Les environnements `Before` et `After` portent leurs résultats attendus. Le script `run-bruno.sh` enregistre des résumés sans mots de passe ni jetons d'accès.

## Six constats et corrections

| Cas | Cause dans la version avant | Contrôle après | Preuve observée |
|---|---|---|---|
| F01, lecture d'un objet privé | Recherche du rapport par identifiant sans contrôle du propriétaire ni du droit de lecture | Le propriétaire ou un bénéficiaire enregistré est exigé | Eve reçoit le rapport avant, puis HTTP 403 après. Alice et Bob lisent R-001 dans les deux versions. |
| F02, fonction administrateur | Un utilisateur authentifié peut appeler l'export | Le rôle `admin` est exigé | Eve reçoit HTTP 200 avant, puis HTTP 403 après. L'administrateur reçoit HTTP 200 dans les deux versions. |
| F03, propriété `role` | Le profil enregistre le rôle fourni par le client | Seul `bio` est modifiable par ce parcours | Le rôle d'Eve devient `admin` avant et reste `investigator` après. Une lecture ultérieure vérifie l'état persistant. |
| F04, écriture par relecteur | Un droit de lecture suffit à modifier R-001 | Seul le propriétaire peut changer le titre | Bob modifie le titre avant, puis reçoit HTTP 403 après. Le titre stocké est contrôlé avant l'édition légitime d'Alice. |
| F05, exposition du profil | La réponse de profil inclut `password_hash` | La réponse est limitée aux champs publics | La présence du champ est vérifiée sans conserver sa valeur dans le fichier de preuve. |
| F06, taille de page | `per_page=5000` est accepté tel quel | La taille de page est plafonnée à 50 | La requête retourne 120 rapports avant et 50 après. Une demande normale de 20 rapports fonctionne des deux côtés. |

F01 et F04 relèvent de l'autorisation au niveau de l'objet, F02 de l'autorisation au niveau de la fonction, F03 et F05 de la protection des propriétés, et F06 de la consommation des ressources. Ces familles correspondent aux catégories API1, API5, API3 et API4 du [référentiel OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

## Journalisation et conservation des fonctionnalités

Le service `after` écrit un événement `denied` pour la lecture d'Eve, l'export d'Eve, le changement de rôle demandé par Eve et la modification de Bob. Le comparateur lit le journal avec le compte administrateur et vérifie ces quatre couples action/acteur. Les requêtes légitimes ont leurs propres tests. Le résultat ne dépend donc pas uniquement du refus des requêtes sensibles.

Le premier essai du comparateur a détecté une erreur réelle de journalisation. Les refus HTTP 403 fonctionnaient, mais deux événements étaient annulés lorsque l'exception quittait la transaction SQLite. Le code valide désormais l'événement avant de renvoyer le refus. Cette correction a été vérifiée par un nouveau départ avec volumes vides.

## Reproductibilité

`bash exam/reproduce.sh` exécute le parcours complet. Il reconstruit les images, vide uniquement les volumes nommés de Casefile, attend les contrôles de santé, compare les services, installe les outils Node depuis `package-lock.json`, lance Bruno, capture les deux pages dans Chromium et calcule les empreintes des fichiers de preuve.

Avec Nix, la commande est `nix develop --command bash exam/reproduce.sh`. Le fichier `flake.lock` fixe les entrées Nix. Le Dockerfile fixe l'image Python par digest et installe les paquets Python avec les hashes de `requirements.lock`. La [workflow GitHub Actions](../.github/workflows/exam.yml) exécute le même parcours et publie le dossier de preuves comme artefact.

La [release v1.0.0](https://github.com/AnouarMohamed/casefile-api-security-lab/releases/tag/v1.0.0) publie séparément les images `casefile-api-before` et `casefile-api-after` sur GHCR. Le [workflow de publication](../.github/workflows/release.yml) refait les vérifications sur le tag, joint les preuves, puis télécharge les deux images publiées et relance le comparateur HTTP. Les digests immuables sont inscrits dans les notes de release. Le fichier [`compose.release.yaml`](compose.release.yaml) permet de refaire cette comparaison à partir des packages.

Les fichiers à présenter sont [evidence.json](../reports/exam/evidence.json), [report.html](../reports/exam/report.html), [report.png](../reports/exam/report.png), [openapi.png](../reports/exam/openapi.png), les [résultats Bruno avant](../reports/exam/bruno-before.json), les [résultats Bruno après](../reports/exam/bruno-after.json) et [manifest.json](../reports/exam/manifest.json). Le manifeste permet de vérifier l'intégrité des fichiers fournis.

## Interprétation et limites

Les contrôles démontrent six défauts précis sur un jeu de données de laboratoire. F06 démontre une limite de taille de page, sans mesurer une saturation réelle du serveur. Les identifiants et mots de passe sont synthétiques. Le stockage SQLite facilite une remise à zéro fiable. Le [prototype Rust archivé](../archive/rust-notes-prototype/) fournit un historique de conception et ses résultats prévus ne servent pas de preuve pour cette édition Python.

### Audit des dépendances — 25 décembre 2026

La mise à jour compatible des dépendances a permis de réduire
le nombre de signalements de 24 à 17.

| Sévérité | Avant | Après |
| --- | ---: | ---: |
| Critique | 1 | 0 |
| Élevée | 13 | 13 |
| Modérée | 10 | 4 |
| Total | 24 | 17 |

Les 17 signalements restants concernent les dépendances de
développement, notamment celles du CLI Bruno. La commande
`npm audit --omit=dev` indique zéro vulnérabilité pour les
dépendances Node.js de production.

Les corrections forcées ont été écartées afin de préserver
la compatibilité des outils. Ces limites restent documentées
pour une maintenance ultérieure. Cet audit ne couvre pas les
dépendances Python ni les images Docker.
