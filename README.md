# Penguin

**Revue de code et arbitrage multi-outils** · Projet 24 · Université Hassan II de Casablanca

Quand deux analyseurs signalent la même ligne avec des niveaux de gravité différents, quelle priorité retenir ? Penguin conserve les observations d’origine, les regroupe pour la revue et relie la décision humaine à une révision Git. Le rapport indique les éléments disponibles pour évaluer une exigence OWASP ASVS.

[Application · accès équipe](https://audit.appsec-review.tech/) · [Scénario de soutenance](docs/release/PRESENTATION-24.md) · [Guide du code](docs/README.md) · [Interface React](frontend/README.md) · [Protocole expérimental](docs/release/BLIND-EVALUATION.md)

![Vue d’ensemble de Penguin avec les dossiers à traiter et leur état](docs/frontend/screenshots/overview.png)

*Capture de l’interface React sur un espace local de démonstration. Les données proviennent de cas pédagogiques et du benchmark public.*

## Essayer Penguin

### Examiner un projet

Dans [Repositories](https://audit.appsec-review.tech/workspace/app/repositories), choisir un dossier local puis **Start audit**. Penguin vérifie les chemins du projet et prépare une revue exportable. Le [parcours GitHub](docs/release/GITHUB-ACCESS.md) permet de consulter les exécutions CI existantes après installation de la GitHub App. Ces deux parcours restent distincts du scénario SAST.

### Comparer deux rapports dans le navigateur

Sur la page d’accueil, choisir **Compare SARIF files**, sélectionner les exports [Semgrep](docs/research/r0/head-semgrep.sarif) et [PMD](docs/research/r0/head-pmd.sarif) du même échantillon OWASP, puis choisir **Compare reports**. Le navigateur recalcule les groupes à chaque import. Les fichiers restent sur le poste.

| Entrée | Observations | Emplacements | Divergences de niveau |
| --- | ---: | ---: | ---: |
| Semgrep et PMD | 50 | 42 | 8 |
| PMD seul | 8 | 8 | 0 |

Le comparateur rapproche les premières localisations par chemin et ligne. Une ligne commune peut contenir plusieurs problèmes. La comparaison avec PMD seul illustre l’effet de la couverture sur les divergences visibles.

### Rejouer la revue sur un dépôt Git local

Depuis la racine du dépôt, avec Python 3.12 et Git, installer les dépendances puis lancer le parcours pédagogique.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-release.txt
python -m benchmark.rc_guided_demo --fixture java --decision deferred --export ../penguin-reviews
```

Chaque exécution produit un dépôt Git dans `repository/` et une décision dans `review.json`, sous un nouveau dossier. Remplacer `java` par `python` pour changer de cas. Le worker traite deux observations rédigées pour le cours et vérifie les droits du réviseur. Le reçu indique le nombre d’exécutions de scanners et d’appels au modèle, tous deux à zéro dans ce parcours hors ligne.

Avec Docker et les deux images locales, remplacer `--fixture java` par `--fixture console` pour exécuter Semgrep et PMD sur un exemple Java généré. Ce contrôle de style produit deux rapports SARIF et une revue commune. Voir le [scénario en direct](docs/release/PRESENTATION-24.md).

Pour une [revue assistée par Qwen](docs/release/PRESENTATION-24.md), ajouter `--advisor`. Le modèle choisit les éléments à consulter puis une question de suivi. Les deux appels figurent dans `advisor.calls` lorsque la revue aboutit.

## Suivre une revue

| Étape | Travail effectué | Code |
| --- | --- | --- |
| Collecter | Consigner la révision, les outils et les résultats disponibles | [Worker](deploy/audit_worker.py) |
| Rapprocher | Conserver les preuves et repérer les doublons possibles | [Regroupement](app/agents.py) |
| Évaluer | Comparer les niveaux et signaler les désaccords | [Priorité](app/agents.py) · [Niveaux SARIF](app/sarif_levels.py) |
| Rapporter | Documenter la référence ASVS, les incertitudes et la décision | [Rapport](app/agents.py) · [Historique](deploy/store.py) |

![Rapport d’une pull request pédagogique avec une couverture partielle et les dossiers de revue](docs/frontend/screenshots/review.png)

Dans cet exemple, deux outils ont terminé et le troisième a fourni des données incomplètes. L’onglet **Coverage** permet de vérifier ce point avant de conclure.

## Architecture et outils

- **Interface** — React, TypeScript, Vite et CSS. Les modèles HTML servent aux rapports autonomes et à l’interface de secours.
- **Application** — Python, FastAPI, SQLite, worker de traitement et contrôles d’accès par dépôt.
- **Analyse** — Semgrep, PMD et Bandit selon le profil autorisé. Le [workflow CodeQL](.github/workflows/public-codeql.yml) concerne le périmètre public prévu. Les contrôles GitHub lancés depuis l’application exigent un opérateur et un accès Actions configuré.
- **Évaluation** — [OWASP Benchmark](docs/research/r0/evaluation.json) et [Juliet](docs/research/juliet-digest-followup.md) utilisent des cohortes distinctes. Les résultats de développement restent spécifiques à ces échantillons.

## Développement et tests

Les instructions de compilation et de démarrage avec des données de démonstration figurent dans le [guide frontend](frontend/README.md). Pour les tests locaux, utiliser l’environnement Python ci-dessus, Node.js 24 et pnpm 11.

```bash
pnpm install --frozen-lockfile
pnpm --dir frontend install --frozen-lockfile
pnpm test
pnpm --dir frontend test
pnpm --dir frontend run lint
APPSEC_HOSTED_OPT_IN=no python -m unittest discover -s tests
```

Certaines suites utilisent un [environnement MCP isolé](.github/workflows/rc-backend-regression.yml) ou une image Docker précise. Le [tableau de bord historique](demo/index.html) reste consultable après téléchargement du dépôt.

**Équipe Penguin** · Ossama Ashad et Hamza Elhaddaji
