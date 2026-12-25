# Connexion GitHub et revue de projet

## Choisir le parcours

Dans [Repositories](https://audit.appsec-review.tech/workspace/app/repositories), choisir une source. La politique Cloudflare Access s’applique avant la connexion à Penguin.

- **Local project folder** lit les chemins de fichiers dans le navigateur. Les contrôles cherchent un README, des fichiers de test, une configuration CI et un manifeste de dépendances. Ils ne lancent aucune commande du projet. Un fichier manquant indique un point à vérifier.
- **GitHub Actions** consulte les résultats disponibles pour la branche par défaut. Penguin demande les 30 exécutions les plus récentes, retient la révision de la dernière exécution admissible et conserve le dernier résultat de chaque workflow de cette révision. Il peut s’agir d’une révision antérieure au dernier commit. L’absence de résultat ne valide aucun test.
- **Compare SARIF files** compare les rapports déjà produits par des analyseurs. Le scénario [de soutenance](SOUTENANCE-30.md) explique la démonstration SAST séparée.

Après **Start audit**, choisir une décision et ajouter une justification. **Ask Qwen for a next step** transmet seulement deux catégories au modèle du serveur, le bilan et la décision. Le modèle choisit un axe de suivi parmi trois options. Les explications sont prédéfinies. Exporter le JSON avant de changer de projet. Le fichier peut contenir des noms de fichiers, des noms de dépôts, des exécutions et des notes privées.

## Installation par le propriétaire

Créer une GitHub App avec comme page d’accueil `https://audit.appsec-review.tech/` et comme URL de retour `https://audit.appsec-review.tech/api/operations/github.callback`. Désactiver les webhooks. Limiter les permissions des dépôts à **Actions** et **Metadata** en lecture. Autoriser les installations par les comptes concernés.

Le service lit `/model-config/github-app.json` dans le conteneur. Provisionner les trois champs `client_id`, `client_secret` et `slug` dans le montage privé, en lecture seule. Ne jamais les publier. Configurer le domaine principal, les sessions Penguin et l’inscription personnelle. Le bouton apparaît lorsque la configuration est présente sur le domaine principal. L’activation n’ouvre aucun accès Cloudflare supplémentaire.

Chaque propriétaire choisit les dépôts autorisés à l’installation. Une organisation peut exiger une approbation. Se connecter avec **Continue with GitHub**, puis actualiser les accès. Une identité GitHub reçoit un espace personnel séparé sans droit sur les rapports d’équipe. Le jeton utilisateur reste temporairement en mémoire du processus. Après un redémarrage ou une expiration, se reconnecter. Le mode actuel utilise un seul processus API.

Vérifier avec deux comptes distincts que chacun voit uniquement ses installations. Retirer un dépôt côté GitHub et vérifier que le chargement du rapport échoue après retrait. Comparer l’identifiant de révision et les résultats exportés à GitHub Actions. Tester aussi un dépôt sans workflow et une connexion annulée.
