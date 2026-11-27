# Soutenance, API Casefile

## Problématique

Une API de rapports d'incident peut authentifier correctement un utilisateur et pourtant lui donner accès à une ressource, à une propriété ou à une fonction qu'il ne devrait pas utiliser. Le projet compare deux politiques sur la même API Python et les mêmes données synthétiques.

## Hypothèses vérifiées

| Référence | Question | Preuve |
|---|---|---|
| F01, API1 | Eve peut-elle lire le rapport privé d'Alice ? | Requête `GET /reports/r-001`, corps de réponse avant, refus HTTP 403 après, accès légitime Alice et Bob conservé. |
| F02, API5 | Eve peut-elle exporter l'index administrateur ? | Requête `GET /admin/reports`, succès avant, refus HTTP 403 après, succès admin conservé. |
| F03, API3 | Eve peut-elle changer son rôle en modifiant son profil ? | Requête `PATCH /users/me` suivie de `GET /users/me` pour contrôler le rôle enregistré. Le champ `bio` reste modifiable. |
| F04, API1 | Bob peut-il modifier un rapport partagé en lecture seule ? | Requête `PUT /reports/r-001` suivie d'une lecture du titre enregistré. Alice peut encore modifier son propre rapport. |
| F05, API3 | Le profil révèle-t-il un hash de mot de passe ? | Présence du champ vérifiée avant et absence vérifiée après, sans enregistrer sa valeur dans le rapport. |
| F06, API4 | Une demande de page démesurée est-elle bornée ? | `per_page=5000` retourne 120 rapports avant et 50 après. Une page de 20 reste disponible. |

Les catégories API1, API3, API4 et API5 suivent [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

## Déroulé de cinq minutes

1. Présenter la matrice d'accès dans `exam/README.md` et les deux conteneurs Docker sains.
2. Exécuter la collection Bruno avec l'environnement `Before`, puis `After`.
3. Ouvrir `reports/exam/report.html` et montrer les résultats F01 à F06 ainsi que les parcours légitimes.
4. Montrer les conditions d'autorisation dans `exam/app.py` et expliquer le contrôle de l'état enregistré pour F03.
5. Ouvrir `reports/exam/evidence.json` et `reports/exam/manifest.json` pour retrouver les réponses HTTP, la date, le commit et les empreintes des captures.

## Questions possibles du jury

**Pourquoi le test F03 lit-il le profil après la modification ?** Une réponse HTTP 200 indique seulement que la requête a été traitée. La lecture suivante vérifie le rôle réellement enregistré.

**Pourquoi les tests positifs sont-ils nécessaires ?** Un service qui refuse tout pourrait sembler sécurisé. Les accès d'Alice, Bob et de l'administrateur prouvent que la politique autorise aussi les opérations prévues.

**Comment reproduire le résultat ?** `bash exam/reproduce.sh` reconstruit les services, réinitialise les volumes, exécute le comparateur et Bruno, capture les pages et calcule le manifeste. `nix develop --command bash exam/reproduce.sh` fournit l'environnement Nix. GitHub Actions exécute la même commande.

**Les images présentées sont-elles publiées ?** La release v1.0.0 contient les commandes de téléchargement, les digests des deux images GHCR et une archive des preuves. Le workflow de release relance le comparateur sur les images récupérées depuis GHCR, pas seulement sur les constructions locales.

**Limites du prototype ?** La démonstration cible six défauts précis. F06 vérifie la limite de page sans simuler une saturation. Le stockage SQLite et les identifiants synthétiques servent à un laboratoire local. Les autres vulnérabilités décrites dans l'ancien prototype Rust ne sont pas incluses dans la comparaison Python.
