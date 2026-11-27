# Rapport d'analyse et de sécurisation

## Périmètre et méthode

Le système étudié est une API REST Python de gestion de rapports d'incident synthétiques. Les deux services Docker exécutent le même code avec deux politiques d'autorisation explicitement différentes et des volumes SQLite distincts. Le jeu initial contient quatre utilisateurs, un rapport privé et un droit de lecture attribué au relecteur. Le script `exam/run.sh` réinitialise ces volumes avant chaque comparaison complète.

Les résultats ci-dessous correspondent à l'exécution enregistrée dans [`reports/exam/evidence.json`](../reports/exam/evidence.json). Le script `exam/compare.py` envoie les requêtes HTTP réelles, valide les réponses et renvoie un code d'échec si une attente n'est pas satisfaite. Le rapport HTML et les captures sont les vues de cette exécution.

## Modèle de menace

L'acteur étudié est Eve, une utilisatrice authentifiée sans droit sur le rapport R-001 et sans rôle administrateur. Les opérations légitimes de comparaison sont la lecture par Alice, propriétaire, la lecture par Bob, relecteur autorisé, l'export par l'administrateur et la modification du champ `bio` par Eve. Ce cadre teste les contrôles d'autorisation après authentification.

## Résultats observés

| Cas | Avant | Après | Critère de vérification |
|---|---|---|---|
| F01, lecture du rapport privé par Eve | HTTP 200, contenu de R-001 reçu | HTTP 403 | Le corps avant contient l'identifiant du rapport. Alice et Bob reçoivent toujours HTTP 200. |
| F02, export administrateur par Eve | HTTP 200 | HTTP 403 | L'administrateur reçoit toujours HTTP 200 et la liste contient R-001. |
| F03, modification du rôle par Eve | HTTP 200, rôle enregistré `admin` | HTTP 200, rôle enregistré `investigator` | Une seconde requête lit le rôle réellement persisté. Le champ `bio` est enregistré dans les deux versions. |
| Audit des refus | Hors périmètre du service avant | HTTP 200 sur l'endpoint d'audit, trois événements `denied` présents | Les actions `read_report`, `export_reports` et `change_role` sont attribuées à Eve. |

L'exécution propre du 27 novembre 2026 a validé **15 résultats attendus sur 15**. Ce nombre inclut les opérations légitimes et la vérification des événements d'audit. Il ne signifie pas que l'API a subi un audit de sécurité exhaustif.

## Causes et corrections

### F01, autorisation au niveau de l'objet

La version avant retourne le rapport après recherche par identifiant sans imposer la propriété ni le droit de lecture. La version après exige que l'utilisateur soit propriétaire ou bénéficiaire d'un droit enregistré. La décision est prise dans [`app.py`](app.py), fonction `get_report`. La lecture par Alice et Bob vérifie que la correction conserve l'usage prévu.

### F02, autorisation au niveau de la fonction

La version avant permet à tout utilisateur authentifié d'appeler l'export administrateur. La version après exige le rôle `admin` dans la fonction `admin_reports`. Le test positif de l'administrateur empêche un refus global de passer pour une correction.

### F03, autorisation au niveau des propriétés

La version avant accepte le champ `role` dans la modification du profil et l'enregistre. La version après conserve le rôle sous contrôle serveur tout en autorisant `bio`. La lecture ultérieure du profil prouve l'état stocké. La fonction concernée est `update_profile`.

## Reproductibilité et preuves

- [Rapport HTML](../reports/exam/report.html), généré à partir des réponses observées.
- [Données JSON](../reports/exam/evidence.json), contenant les réponses et les critères de validation.
- [Capture réelle du rapport](../reports/exam/report.png), faite dans Chromium avec Playwright après génération.
- [Capture réelle de la documentation OpenAPI](../reports/exam/openapi.png), faite sur le service Docker `after` en cours d'exécution.
- [Collection Bruno](bruno/), avec les environnements `Before` et `After`.
- [Résultats Bruno avant](../reports/exam/bruno-before.json) et [après](../reports/exam/bruno-after.json), résumés sans jetons d'accès.

## Limites

Ce cas d'étude couvre trois règles d'autorisation et leurs opérations légitimes associées. Le compte de démonstration et son mot de passe sont synthétiques. Le prototype Rust antérieur contient d'autres scénarios mais ses résultats prévus n'entrent pas dans ce rapport.
