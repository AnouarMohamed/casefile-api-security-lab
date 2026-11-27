# Soutenance, API Casefile

## Problématique

Une API de rapports d'incident peut authentifier correctement un utilisateur et pourtant lui donner accès à une ressource, à une propriété ou à une fonction qu'il ne devrait pas utiliser. Le projet compare deux politiques sur la même API Python et les mêmes données synthétiques.

## Hypothèses vérifiées

| Référence | Question | Preuve |
|---|---|---|
| F01, API1 | Eve peut-elle lire le rapport privé d'Alice ? | Requête `GET /reports/r-001`, corps de réponse avant, refus HTTP 403 après, accès légitime Alice et Bob conservé. |
| F02, API5 | Eve peut-elle exporter l'index administrateur ? | Requête `GET /admin/reports`, succès avant, refus HTTP 403 après, succès admin conservé. |
| F03, API3 | Eve peut-elle changer son rôle en modifiant son profil ? | Requête `PATCH /users/me` suivie de `GET /users/me` pour contrôler le rôle enregistré. Le champ `bio` reste modifiable. |

Les catégories API1, API3 et API5 suivent [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

## Déroulé de cinq minutes

1. Présenter la matrice d'accès dans `exam/README.md` et les deux conteneurs Docker sains.
2. Exécuter la collection Bruno avec l'environnement `Before`, puis `After`.
3. Ouvrir `reports/exam/report.html` et montrer les résultats F01 à F03 ainsi que L01 à L05.
4. Montrer les conditions d'autorisation dans `exam/app.py` et expliquer le contrôle de l'état enregistré pour F03.
5. Ouvrir `reports/exam/evidence.json` afin de retrouver les réponses HTTP, la date et le commit.

## Questions possibles du jury

**Pourquoi le test F03 lit-il le profil après la modification ?** Une réponse HTTP 200 indique seulement que la requête a été traitée. La lecture suivante vérifie le rôle réellement enregistré.

**Pourquoi les tests positifs sont-ils nécessaires ?** Un service qui refuse tout pourrait sembler sécurisé. Les accès d'Alice, Bob et de l'administrateur prouvent que la politique autorise aussi les opérations prévues.

**Comment reproduire le résultat ?** `bash exam/run.sh` reconstruit les deux services, réinitialise les volumes du laboratoire, attend les vérifications de santé et produit les fichiers de preuve. Le code de sortie est non nul si une attente échoue.

**Limites du prototype ?** La démonstration cible trois règles d'autorisation. Le stockage SQLite et les identifiants synthétiques servent à un laboratoire local. Les autres vulnérabilités décrites dans l'ancien prototype Rust ne sont pas incluses dans la comparaison Python.
