# Penguin · Projet 24

[Soutenance de 30 minutes et questions du jury](SOUTENANCE-30.md)

## Avant la projection

Ouvrir [Penguin](https://audit.appsec-review.tech/) et effectuer la connexion Cloudflare Access hors projection. L’accès est réservé à l’équipe. Vérifier la [page de comparaison](https://audit.appsec-review.tech/?compare) avant de démarrer le chronomètre. Préparer Docker et conserver les exports locaux en cas de coupure réseau.

## Lancer les deux outils en direct

Sur le Mac de présentation, démarrer Docker puis **Analyse-Java.command**. Appuyer sur Entrée pour différer la décision. Pendant le traitement, présenter les exports du benchmark. Depuis le dépôt, la commande équivalente sans Qwen est la suivante.

```bash
python -m benchmark.rc_guided_demo --fixture console --decision deferred --export ../penguin-reviews
```

Les [images Semgrep et PMD](../../benchmark/classroom_console.py) doivent déjà être présentes dans Docker. Les deux conteneurs sans réseau analysent un exemple Java généré qui écrit sur la console. Ouvrir les deux copies SARIF du sous-dossier `Compare` dans **Compare SARIF files**. Vérifier deux observations sur une ligne, une divergence entre `note` et `warning`, puis montrer la priorité `warning` et la décision dans `review.json`. Les copies alignent les chemins Docker. Les originaux restent à la racine du résultat. Le champ `artifacts` contient les empreintes des deux rapports. Cette règle de style ne justifie aucun rattachement ASVS. Pour illustrer une preuve ASVS insuffisante, enchaîner avec le cas préparé ci-dessous.

## Préparer les preuves

Ouvrir le [guide du code](../README.md) et les deux exports du benchmark. Dans le dépôt, avec l’environnement Python activé, exécuter la commande ci-dessous. Choisir la décision en fonction du cas présenté.

```bash
python -m benchmark.rc_guided_demo --fixture java --decision deferred --export ../penguin-reviews
```

Ouvrir le dossier indiqué par le programme. Comparer `git -C repository rev-parse HEAD` au champ `commit` de `review.json`. Montrer les deux observations, le contrôle ASVS, l’identifiant de citation et l’événement de revue. La base temporaire est supprimée après exécution. Le dépôt et le reçu restent disponibles. Les observations du scénario sont pédagogiques et les compteurs de scanners et de modèles restent à zéro.

## Variante avec Qwen · 45 secondes

Ajouter `--advisor` à la commande si Ollama est disponible sur `127.0.0.1:11434` avec la version de Qwen 2.5 0.5B identifiée dans [classroom_advisor.py](../../benchmark/classroom_advisor.py). Sur le Mac de présentation, lancer **Revue-IA.command**. Le lanceur établit une connexion SSH temporaire vers le modèle du serveur Penguin.

Dans `review.json`, ouvrir `advisor.calls`. Qwen choisit une vue, puis reçoit les niveaux ou l’état des preuves ASVS et la décision humaine. Il sélectionne ensuite une question dans une liste fermée. Montrer les deux choix, la question et `advisor.model_requests`. Le compteur à la racine concerne uniquement le traitement initial. La décision humaine reste inchangée.

Si la question porte sur les deux avis, expliquer que le regroupement conserve la provenance et les niveaux de chaque outil. La priorité sert au tri. Elle ne suffit pas pour établir la conformité. Si le modèle est indisponible, présenter le reçu hors ligne et signaler cette limite.

## Scénario à deux voix · 5 minutes

**0:00 · Ossama** — « Deux outils peuvent signaler la même ligne avec des niveaux différents. Comment garder les deux preuves et justifier la décision finale ? »

**0:30 · Hamza** — Dans **Compare SARIF files**, ouvrir [Semgrep](../research/r0/head-semgrep.sarif) et [PMD](../research/r0/head-pmd.sarif) ensemble. Ce sont les exports archivés du même benchmark. Montrer le calcul effectué dans le navigateur. Les 50 observations donnent 42 emplacements, dont 8 avec des niveaux différents. Les 34 observations de console expliquent la différence avec le sous-ensemble de 16 observations étudié pour les empreintes.

**1:30 · Ossama** — Ouvrir la première divergence. « Semgrep utilise le niveau error et PMD le niveau warning par défaut. La priorité exige du contexte. » Saisir « À vérifier — usage cryptographique à confirmer. Référence envisagée ASVS 5.0.0-11.4.1. » Exporter le JSON et retrouver la décision, les deux chemins originaux et les empreintes des fichiers.

**2:30 · Hamza** — Pour démontrer un nouveau calcul, recharger et choisir le seul fichier PMD. Prévoir 8 observations, 8 emplacements et 0 divergence entre outils. Expliquer pourquoi la disparition des divergences provient du changement de couverture.

**3:15 · Ossama** — Dans le compte de revue, présenter les quatre rôles sur une trace disponible. Pour chaque rôle, montrer son entrée, sa décision et son résultat. Distinguer les données archivées des étapes exécutées aujourd’hui. Vérifier la mémoire en rouvrant une décision enregistrée dans l’espace privé.

**4:30 · Ensemble** — « Ce regroupement réduit le nombre d’emplacements à examiner. Il ne mesure pas la précision. » Présenter séparément la couverture CodeQL et les limites de Juliet. En cas d’indisponibilité du serveur, terminer avec le JSON exporté et le protocole Juliet.

## Vérifications complémentaires

1. Ouvrir la page d’accueil puis **Compare SARIF files**. Choisir deux exports SARIF 2.1.0 d’une même révision avec la même racine. Montrer les noms des outils et les empreintes dans le JSON exporté. Le navigateur traite de nouvelles données localement. Les analyseurs ont déjà produit ces fichiers.
2. Comparer les niveaux de deux observations sur une même ligne. Expliquer pourquoi une ligne commune ne prouve pas que les règles décrivent le même problème. Inscrire une décision, une preuve et, si elle est justifiée, une référence ASVS. Exporter avant de changer les fichiers.
3. Avec un compte de revue autorisé, ouvrir **New audit**. Vérifier la paire approuvée, les versions et la disponibilité du worker. Lancer uniquement le profil autorisé, puis montrer le nouvel identifiant, son heure et son état final. En cas d’échec, présenter le diagnostic. Une exécution PMD + Semgrep ne valide pas CodeQL.
4. Dans le nouveau rapport, vérifier les traces et les auteurs des décisions. Ouvrir la preuve source, enregistrer une décision humaine, recharger puis vérifier sa persistance. Montrer un effet de la rétroaction sur une étape suivante seulement si la trace le prouve.
5. Avec un compte personnel, **Repositories** permet une vérification séparée d’un nouveau package-lock.json. Le consentement porte sur les noms et versions transmis à OSV. Cette vérification concerne les dépendances.

## Grille de validation du catalogue, sujet 24

| Attendu | Preuve à présenter | Limite à signaler |
| --- | --- | --- |
| Lanceur-Analyseurs | Identifiant, révision, horodatage et état par outil | Distinguer un reçu importé d’une exécution en direct |
| Déduplicateur | Observations avant et après regroupement, provenance conservée | Vérifier les rapprochements |
| Évaluateur-Sévérité | Divergence, éléments de preuve, décision ou abstention | Un niveau de scanner seul ne suffit pas |
| Rédacteur-ASVS | Rapport avec contrôle, version, citation et justification | Aucune certification automatique |
| Mémoire et rétroaction | Décision persistée et trace de sa réutilisation | La seule persistance ne démontre pas une boucle |
| Semgrep et CodeQL | Deux reçus complets pour le périmètre annoncé | Vérifier les diagnostics et les exclusions |
| OWASP Benchmark et Juliet | Cohortes, dénominateurs et résultats séparés | Résultats de développement, sans généralisation |

Les quatre étapes d’une interface ne prouvent pas à elles seules une coopération autonome. Montrer les appels d’outils, messages entre rôles et décisions effectivement enregistrées. Conserver la distinction entre le mode local, le worker privé et les opérations GitHub sur entrées fixes.

Voir [le protocole Juliet](../research/juliet-protocol.md), [le suivi Juliet](../research/juliet-digest-followup.md) et [le protocole d’évaluation indépendante](BLIND-EVALUATION.md).
