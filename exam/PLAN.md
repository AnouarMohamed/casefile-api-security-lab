# Plan de livraison et critères d’acceptation

## Fil conducteur

Quatre identités et 120 rapports d’incident synthétiques permettent d’expliquer six défauts. Le jury peut inspecter la matrice avant/après, les réponses HTTP, les vérifications de l’état enregistré et le code de chaque correction.

## Réalisation

Le même contrat d’API Python s’exécute dans deux conteneurs Docker avec des volumes SQLite isolés. Les services sont exposés sur la boucle locale. Les données initiales contiennent un rapport privé, un droit de lecture accordé à Bob et assez de rapports pour vérifier la limite de pagination.

## Vérification

Depuis des volumes Casefile vides, démontrer les six comportements vulnérables et les six contrôles corrigés. Vérifier également les opérations légitimes du propriétaire, du relecteur et de l’administrateur, la mise à jour du profil, l’édition autorisée, une page normale et les événements d’audit produits par les refus.

## Reproduction et preuves

Fixer les entrées Nix, le digest de l’image Docker, les hashes des paquets Python et les versions Node. Exécuter `exam/reproduce.sh` localement et dans GitHub Actions. Générer les réponses HTTP, le rapport HTML, les résultats Bruno assainis, les captures réelles de Chromium et le manifeste SHA-256 à partir d’une même exécution.

## Critères d’acceptation

- Les deux services deviennent sains après la remise à zéro.
- Les six défauts avant et les six comportements corrigés après sont observés.
- Les opérations légitimes conservent le comportement attendu.
- Bruno passe dans les deux environnements.
- Le rapport, les captures et le manifeste correspondent à une exécution terminée.
- La CI exécute la même commande et publie les preuves comme artefact.
- La release publie les deux modes comme packages GHCR distincts, vérifie les images retéléchargées et joint le dossier de preuves.
