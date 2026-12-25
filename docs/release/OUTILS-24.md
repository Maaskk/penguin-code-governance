# Penguin · Guide des outils pour le jury

[Catalogue de Penguin](https://audit.appsec-review.tech/workspace/app/integrations) · [Revue de projet](https://audit.appsec-review.tech/workspace/app/repositories) · [Comparaison SARIF](https://audit.appsec-review.tech/?compare) · [Scénario de 30 minutes](SOUTENANCE-30.md)

État vérifié le 25 décembre 2026 avec le compte de revue académique. Les permissions dépendent du compte et du dépôt. Le catalogue comporte 24 entrées, dont certaines regroupent plusieurs fournisseurs. Qwen et les contrôles du navigateur ont un parcours séparé.

## Démonstration en quatre étapes

1. **Collecter.** Lancer Analyse-Java.command sur le Mac préparé. Ouvrir le dossier Resultats indiqué à la fin. Comparer le commit de repository avec review.json. Les deux analyseurs lisent un exemple Java généré. Le code du projet reste inexécuté.
2. **Regrouper.** Importer les deux copies SARIF du dossier Compare. Elles harmonisent les chemins des conteneurs. Les deux originaux restent disponibles pour vérifier leurs empreintes. Penguin regroupe deux avis sur une ligne. Vérifier la règle et le contexte avant de conclure à un doublon.
3. **Évaluer.** Comparer note et warning, expliquer la priorité warning, puis montrer la décision du réviseur. Les appels de Qwen guident la discussion. Le choix humain reste distinct de la priorité calculée.
4. **Rapporter.** Exporter le JSON avant de changer les entrées. Une sortie console ne suffit pas à conclure sur ASVS. Utiliser ensuite Presentation.command pour illustrer une preuve ASVS insuffisante sur un exemple pédagogique préparé.

## Les 24 entrées du catalogue

Les données chiffrées des opérations hébergées proviennent des [13 reçus de la suite GitHub](https://github.com/Maaskk/penguin-code-governance/actions/runs/49189785418). Ces traitements ont eu lieu sur des entrées différentes. Le fichier privé Preuves/13-outils.json conserve les métriques. Un reçu complet confirme l’exécution sur le périmètre annoncé.

| N° | Outil | Fonction et exemple à expliquer | État et limite |
|---|---|---|---|
| 01 | Semgrep | Applique une règle de code. La sortie console Java donne note. | Démonstration en direct vérifiée. Worker sur entrées approuvées. |
| 02 | PMD | Examine le style Java. SystemPrintln donne warning sur la même ligne. | Démonstration en direct vérifiée. Worker sur entrées approuvées. |
| 03 | Bandit | Produit des observations sur du Python. Montrer le profil Python et sa portée. | Le worker propose un lancement autorisé. Le scénario Python préparé utilise des observations écrites à l’avance. |
| 04 | CodeQL | Analyse le code Java. Sur app/java de Penguin, le reçu indique 0 observation et 0 diagnostic. | Rapport disponible. Sur les six fichiers OWASP, couverture incomplète. Voir le second reçu ci-dessous. |
| 05 | Gitleaks | Recherche les secrets exposés. Le résumé masque les valeurs. | Reçu de 3 fichiers approuvés, 0 observation. |
| 06 | SpotBugs / FindSecBugs | Analyse le bytecode Java. Montrer le cas pédagogique compilé. | Reçu SpotBugs de 1 observation. Aucun résultat séparé revendiqué pour FindSecBugs. |
| 07 | Trivy | Examine la configuration du Dockerfile public. | Reçu de 1 observation. |
| 08 | Syft | Inventorie les composants du frontend à partir du manifeste et du verrou de versions. | Reçu de 58 composants. Un inventaire ne mesure pas la gravité. |
| 09 | OSV-Scanner | Compare les versions de dépendances aux avis connus. | Reçu de 3 paquets Python, 0 correspondance dans la base utilisée. |
| 10 | Dependency-Track | Suit un inventaire logiciel dans le projet associé. | Service configuré pour Maaskk/penguin-code-governance. Hors périmètre du compte de revue académique. |
| 11 | Checkov | Contrôle la configuration d’infrastructure du Dockerfile. | Reçu de 1 observation. Vérifier les règles avant de la rapprocher de Trivy. |
| 12 | Zizmor | Évalue les fichiers de workflows GitHub Actions. | Reçu de 4 observations. |
| 13 | GitHub CI/CD | Consulter les tests backend et frontend de Penguin dans GitHub Actions. | Les workflows du dépôt existent. La fiche CI du catalogue reste non configurée. L’accès GitHub personnel a son propre parcours. |
| 14 | DefectDojo | Suit les observations d’un dossier de revue. | Connexion vérifiée pour synthetic/guided-java. La présence du service ne prouve pas un nouvel export. |
| 15 | OPA / Conftest | Applique une règle de publication à un résumé d’audit. | Reçu OPA avec décision review. Une revue humaine est requise. |
| 16 | Cosign / in-toto | Vérifie les signatures et la provenance d’un artefact de démonstration. | Reçu de 2 signatures vérifiées et modification rejetée. |
| 17 | OpenSSF Scorecard | Mesure des pratiques du dépôt GitHub de Penguin. | Reçu de 8 contrôles, note historique de 4,2 sur 10. |
| 18 | OWASP ZAP | Analyse passive d’une réponse de connexion enregistrée. | Reçu de 4 observations et 0 requête envoyée par le scanner. |
| 19 | OpenTelemetry | Montre les étapes instrumentées et les traces disponibles pour un job. | Lecture des traces disponible. Une trace confirme une étape, pas son exactitude. |
| 20 | MCP | Relie le worker aux outils autorisés dans le cours. Montrer un appel et son reçu. | Profil pédagogique disponible. |
| 21 | Code as Action | Calcule des agrégats dans un environnement isolé sur un gabarit fixé. | Reçu de 8 cas et 8 divergences. |
| 22 | Groq / Gemini | Proposent une aide à la revue sur preuves publiques autorisées. | Des réponses ont été acceptées lors d’essais précédents. La disponibilité actuelle dépend de la configuration et des quotas. |
| 23 | OpenRouter / Alibaba | Fournisseurs optionnels de suggestions. | Fiche accessible. Les essais documentés ont reçu 429 et 403. Aucun succès revendiqué pour ces essais. |
| 24 | ScopeForge | Entrée réservée pour une intégration future. | Indisponible. Interface et licence à préciser. |

## Trois autres fonctionnalités

- **Qwen 2.5 0.5B.** Dans la revue du navigateur, le modèle reçoit le bilan et la décision, puis sélectionne une recommandation parmi trois possibilités. Dans le scénario Java assisté, il choisit une vue puis une question de suivi. Montrer les champs réellement enregistrés.
- **Dossier local.** Le navigateur cherche le README, les tests, la configuration CI et les déclarations de dépendances dans les chemins. La présence de fichiers de test ne prouve pas leur succès.
- **GitHub App.** Après installation et autorisation par le propriétaire, Penguin consulte les résultats existants de la branche par défaut sur les dépôts accessibles aux deux parties. Ce parcours en lecture seule ne déclenche aucun workflow. Le compte Penguin reste distinct de la connexion Cloudflare.

## Réponse à la question sur CodeQL

Le [pilote OWASP](https://github.com/Maaskk/penguin-code-governance/actions/runs/49112304290) a produit un reçu sur six fichiers de [BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava/tree/cf1a3e951c25e07dee587d5d6f5474f22f81928c). Dans Preuves/receipt.json, phase vaut completed et status vaut codeql_coverage_incomplete. Le traitement a terminé avec un diagnostic. Nous ne pouvons pas conclure à l’absence de problèmes. Le résultat complet sur le [code Java de Penguin](https://github.com/Maaskk/penguin-code-governance/tree/51a3512f2186670aaece82859f79c2b788081aa9/app/java) répond à une question différente.

Pour les mesures OWASP et Juliet, préciser la cohorte, le nombre de cas annotés et les limites. Distinguer les 50 observations des deux rapports OWASP, les 42 emplacements, les 8 divergences et les 34 cas positifs retrouvés sur 51 dans la cohorte Juliet. Ces nombres ne partagent pas le même dénominateur.
