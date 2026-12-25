# Penguin · Projet 24 · Soutenance de 30 minutes

[Guide des 24 outils, exemples et limites](OUTILS-24.md)

Prévoir 22 minutes de présentation et 8 minutes de questions. Si les questions arrivent pendant la démonstration, raccourcir la visite du code. Garder le temps consacré à CodeQL et aux limites.

Avant de projeter, ouvrir [Penguin](https://audit.appsec-review.tech/?compare), effectuer la connexion Cloudflare, démarrer Docker et ouvrir le [dépôt du projet](https://github.com/Maaskk/penguin-code-governance). Sur le Mac de présentation, ouvrir le dossier Penguin-Projet-24. Les liens GitHub ci-dessous permettent aussi de consulter les preuves sans relancer les traitements hébergés.

## Déroulé à deux voix

| Minutes | Qui | À dire et à montrer |
| --- | --- | --- |
| 0–2 | Ossama | « Deux outils signalent la même ligne avec des niveaux différents. Comment décider quoi traiter et conserver la justification ? » Présenter les quatre rôles du sujet 24 et annoncer le critère de réussite. On doit pouvoir remonter de la décision aux rapports et à la révision Git. |
| 2–5 | Hamza | Lancer Analyse-Java.command. Entrée choisit deferred. Pendant le calcul, dessiner le chemin du dépôt Git vers les analyseurs, les rapports SARIF, le regroupement, la priorité, le rapport et la revue humaine. Préciser ce qui tourne sur le Mac, dans le navigateur et sur le VPS. |
| 5–9 | Ossama | Ouvrir le nouveau dossier indiqué par Saved classroom evidence. Montrer repository/Example.java et les deux SARIF originaux. Dans Penguin, charger les deux copies de Compare et cliquer sur Compare reports. Montrer 2 observations, 1 emplacement, 1 divergence. Semgrep indique note et PMD warning. La priorité retenue est warning. Il s’agit d’une règle de style. |
| 9–12 | Hamza | Dans review.json, montrer commit, artifacts, stages, decision et advisor.calls. Le premier choix détermine les éléments transmis au second appel de Qwen. Montrer la question réellement choisie. Le réviseur garde la décision. Distinguer la note exportée dans le navigateur de la décision enregistrée dans le scénario local. |
| 12–15 | Ossama | Ouvrir les deux exports archivés de Rapports pour [OWASP BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava/tree/cf1a3e951c25e07dee587d5d6f5474f22f81928c). Montrer 50 observations, 42 emplacements, 8 divergences. Exporter avant de remplacer les fichiers par PMD seul. On obtient 8 observations, 8 emplacements, 0 divergence. Avec une seule source, la comparaison perd le second avis. |
| 15–18 | Hamza | Présenter les deux reçus CodeQL ci-dessous. Puis ouvrir le [suivi Juliet](https://github.com/Maaskk/penguin-code-governance/blob/main/docs/research/juliet-digest-followup.md). Sur cette cohorte de développement, l’union Semgrep et PMD retrouve 34 cas positifs sur 51, soit 66,7 % de rappel. Les 17 omissions restent visibles. |
| 18–20 | Ossama | Lancer Presentation.command, puis Entrée deux fois. C’est un exemple préparé. Montrer le contrôle ASVS v5.0.0-11.4.1 et insufficient_evidence. Expliquer qu’il manque la preuve du rôle de sécurité du mécanisme étudié. |
| 20–22 | Ensemble | Ouvrir le [guide du code](https://github.com/Maaskk/penguin-code-governance/blob/main/docs/README.md). Conclure en distinguant exécution, couverture et décision. « Notre résultat est une décision traçable, avec les désaccords et les incertitudes qui restent à examiner. » |
| 22–30 | Ensemble | Questions et retour aux fichiers de preuve. Si le jury demande un second essai, changer la décision du cas préparé et comparer les deux reçus. |

## Si le jury propose un autre projet

Pendant les deux minutes de visite du code, ouvrir [Repositories](https://audit.appsec-review.tech/workspace/app/repositories), sélectionner un petit dossier autorisé et choisir **Start audit**. Expliquer les quatre contrôles de structure. Montrer un élément manquant, différer la décision, demander une suggestion à Qwen et exporter le rapport. Le modèle reçoit les catégories de résultat et de décision. La suggestion ne prouve pas qu’un test a été exécuté. Pour le SAST, revenir aux fichiers SARIF et aux traces de la démonstration Java.

## Deux reçus CodeQL à distinguer

- [Suite hébergée de 13 contrôles](https://github.com/Maaskk/penguin-code-governance/actions/runs/49189785418). Les 13 reçus sont complets sur leurs entrées respectives. CodeQL a traité [app/java à la révision 51a3512](https://github.com/Maaskk/penguin-code-governance/tree/51a3512f2186670aaece82859f79c2b788081aa9/app/java). Le reçu indique zéro observation et zéro diagnostic. ZAP a analysé une réponse enregistrée, avec zéro requête de scanner.
- [Essai CodeQL sur OWASP](https://github.com/Maaskk/penguin-code-governance/actions/runs/49112304290). Le traitement a terminé sur six fichiers. Le reçu indique codeql_coverage_incomplete, scanner_diagnostic et zéro observation exploitable. Le workflow vert confirme la production du reçu. La couverture reste incomplète. Aucun calcul de faux négatifs ne peut se déduire du seul écart de lignes.

## Questions probables

**Pourquoi PMD alors que le sujet cite Semgrep et CodeQL ?** PMD fournit un second avis reproductible pour l’exemple Java en direct. CodeQL a ses propres preuves et limites. Cette démonstration ne valide pas une exécution simultanée de Semgrep et CodeQL sur le même périmètre.

**Où est l’autonomie ?** Le worker enchaîne quatre étapes déterministes. Dans la variante assistée, Qwen sélectionne une vue, reçoit son contenu et choisit une question parmi des options autorisées. Ce sont deux choix bornés. Les quatre rôles ne sont pas quatre modèles autonomes.

**Où est la mémoire ?** Montrer le reçu, la révision et l’événement de revue. Le contexte du second appel dépend du premier choix et inclut la décision. La base du scénario local est temporaire. Le reçu exporté persiste. Cela ne démontre aucun apprentissage entre sessions.

**Pourquoi conserver les deux rapports ?** Ils donnent la provenance, la règle et le niveau de chaque outil. Compare harmonise les chemins Docker. Les empreintes de review.json concernent les originaux. Une ligne commune signale une correspondance à examiner.

**Où regarder dans le code ?** Dans le dépôt, ouvrir benchmark/classroom_console.py pour les contrôles, app/agents.py pour le regroupement et la priorité, benchmark/rc_guided_demo.py pour le scénario et benchmark/classroom_advisor.py pour les choix de Qwen.

**Que faire si le réseau ou Docker tombe ?** Ouvrir Comparaison-hors-ligne.command. Utiliser un dossier Resultats antérieur en précisant sa date. Présenter les reçus enregistrés comme des résultats historiques.
