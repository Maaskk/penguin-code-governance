# Projet 24 · Audit de conformité

Ouvrir [SAST audit](https://audit.appsec-review.tech/workspace/app/agents?audit=1) après connexion. Le parcours fonctionne dans le navigateur. Le dépôt GitHub de l’utilisateur, l’application GitHub et GitHub Actions sont facultatifs pour cette page.

## Ce que demande la fiche

Le catalogue, page 5, demande d’arbitrer les verdicts de plusieurs analyseurs statiques. Les quatre rôles sont Lanceur-Analyseurs, Déduplicateur, Évaluateur-Sévérité et Rédacteur-ASVS. La fiche cite OWASP Benchmark et Juliet Test Suite, ainsi que Semgrep et CodeQL. Elle ne précise aucun dépôt GitHub personnel.

## Parcours et preuves

| Onglet | Calcul effectué | Limite |
| --- | --- | --- |
| Live Java | Qwen choisit l’ordre, puis les deux analyseurs exécutent une règle de style fixe. Les autres rôles traitent les résultats s’il y a un cas. | Un seul fichier intégré avec ou sans impression console. Aucune conclusion de sécurité générale. |
| OWASP Benchmark | Les rôles réexaminent un cas parmi huit désaccords enregistrés sur 42 emplacements. | Rapports Semgrep et PMD archivés. |
| Juliet Test Suite | Calcul de la précision, du rappel et du score F1 sur les totaux enregistrés. | Sous-ensemble CWE-328, 51 fichiers. Les totaux Semgrep et PMD ne prouvent pas un accord ligne par ligne. |
| Import SARIF | Regroupement local de deux rapports, suivi de l’examen d’un cas. | La révision commune est déclarée par le relecteur. |
| Java archive | Les rôles analysent une paire de rapports précédemment générée. | Aucun outil relancé. |

## Exécution hébergée

Le site fait appel à deux services internes indépendants. Les services ne reçoivent que le nom d’une des deux variantes fixes. Le code source, une commande, une URL ou une règle fournie par un visiteur ne sont pas acceptés. Le traitement ne dépend pas d’un ordinateur de présentation.

Le service Semgrep 1.188.0 lit le fichier Example.java. CodeQL 2.27.6 réexécute la requête de style Console.ql précompilée sur une copie temporaire de la base Java correspondant au même fichier. Les deux variantes de la base ont été préparées avant la présentation. Chaque variante contient le fichier source correspondant. Le résultat du contrôle est recalculé pendant la session.

Le serveur lie chaque exécution à la session de son propriétaire. Il vérifie l’outil, l’empreinte du fichier, le nombre attendu de résultats du contrôle et leur emplacement avant de les afficher. En cas d’échec il signale le problème. Le mode archive est un choix explicite. L’export JSON contient les durées, les empreintes des rapports temporaires, les observations, les appels au modèle et la décision humaine.

Les choix de Qwen 2.5 0.5B sont bornés par le code. Le modèle reçoit des catégories et des niveaux de sévérité. Le code conserve les observations originales et construit la synthèse à partir des choix. La proposition ASVS n’est pas une certification. Pour une réponse traçable, consigner le motif de la décision et exporter avant de changer de cas.

Les exécutables des analyseurs, les bases préconstruites et les poids du modèle restent sur le serveur. Les résultats des deux jeux de référence sont historiques. Ce dossier ne démontre pas une exécution fraîche des deux outils sur les deux jeux complets.

## Revue en direct d’un dépôt public

Dans Repositories, saisir un dépôt public ou le choisir dans GitHub Actions, puis cliquer sur Run project checks. Penguin relit la branche par défaut et associe la liste des fichiers et les documents lus à une révision précise. Les quatre premiers contrôles cherchent des noms de fichiers. Selon leur présence, Penguin examine aussi README.md, package.json et package-lock.json à la racine. Aucun script du dépôt ne s’exécute.

Lire les explications de chaque contrôle. Le bouton Run AI agents lance ensuite quatre appels à Qwen à la demande. Les résultats restent consultables sans activer le modèle. Le modèle choisit un contrôle dans la catégorie la plus urgente, évalue la preuve, propose une action puis suggère de laisser la revue ouverte ou de demander un suivi. Seuls les statuts et des catégories prédéfinies alimentent ces choix. Le JSON garde les identifiants, durées et options. La personne qui relit le dossier reste responsable de la décision.

Cette revue de projet est distincte de l’arbitrage SAST de l’onglet Live Java. Review past runs lit les résultats GitHub existants. Un dépôt privé, vide, inaccessible ou dont GitHub tronque la liste ne fournit pas de revue publique complète.

## Parcours guidé pour les projets à plusieurs composants

1. Après authentification, ouvrir Repositories. Pour une copie privée, choisir Local project folder. L’envoi des quatre statuts à Qwen est facultatif et désactivé par défaut.
2. Sélectionner la racine du projet. Les répertoires de dépendances et de compilation reconnus sont exclus. La vue par dossier regroupe les fichiers selon les deux premiers niveaux, pas selon une détection automatique des modules.
3. Ouvrir Explore, filtrer par dossier et examiner les compteurs. Une convention de nommage non reconnue ou des tests partagés peuvent expliquer un compteur nul. La recommandation porte sur le projet entier.
4. Choisir ou modifier la proposition et exporter le JSON. Pour une comparaison, ouvrir Compare reports with AI. Vérifier que les deux rapports proviennent de la même révision, puis sélectionner les deux fichiers. L’indication de révision reste déclarative. Chaque changement de cas relance les trois derniers rôles. Exporter la décision avant de passer au cas suivant.

Le domaine public est derrière Cloudflare Access. Une personne invitée doit disposer d’un accès à ce domaine avant de se connecter à Penguin.
