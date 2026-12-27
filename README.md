# Penguin - Projet 24

## Audit de conformité et arbitrage multi-analyseurs

Université Hassan II de Casablanca
Faculté des Sciences Ben M'Sick
Master Data Science et Big Data

Réalisé par :
- ASHAD Ossama
- EL HADDAJI Hamza

Encadré par Pr. Yman Chemlal.

## Présentation

Penguin est une plateforme de revue de code
et d'arbitrage des résultats d'analyse statique.
Elle conserve les preuves originales, identifie
les divergences et accompagne la décision humaine.

Application : https://audit.appsec-review.tech/

L'accès à la démonstration hébergée nécessite
une autorisation Cloudflare Access.

![Accueil](docs/frontend/final/home.png)

## Fonctionnalités

- Analyse des preuves associées à une révision Git.
- Comparaison des rapports SARIF.
- Arbitrage entre analyseurs statiques.
- Revue des dépôts GitHub publics.
- Consultation des exécutions GitHub Actions.
- Analyse locale de la structure d'un projet.
- Assistance par quatre rôles spécialisés.
- Proposition ASVS et validation humaine.
- Export JSON des preuves et décisions.

![Parcours](docs/frontend/final/guide.png)

## Revue d'un projet GitHub

1. Sélectionner un dépôt dans Repositories.
2. Cliquer sur Run project checks.
3. Examiner les résultats et les preuves.
4. Cliquer sur Run AI agents si souhaité.
5. Examiner les recommandations.
6. Exporter le résultat.

![Revue](docs/frontend/final/project-review.png)

## Arbitrage SAST

Le scénario Live Java compare Semgrep et CodeQL
sur un exemple pédagogique contrôlé.

Les quatre rôles sont :

1. Lanceur-Analyseurs.
2. Déduplicateur.
3. Évaluateur-Sévérité.
4. Rédacteur-ASVS.

Les choix du modèle Qwen sont encadrés par
le code. La décision finale reste humaine.

![Arbitrage](docs/frontend/final/arbitration.png)

## Architecture

- Frontend : React, TypeScript, Vite.
- Backend : Python, FastAPI, SQLite.
- Analyse : Semgrep, CodeQL, PMD et Bandit
  selon le scénario et le profil autorisé.
- Intelligence : agents spécialisés et Qwen.
- Intégration : GitHub App et GitHub Actions.
- Déploiement : Docker et Cloudflare Access.

![Workflow](docs/frontend/final/workflow.png)

## Évaluation

Les rapports OWASP Benchmark et Juliet
permettent d'étudier les divergences,
la couverture et les performances.

Le scénario Java hébergé exécute des contrôles
fixes. Les résultats historiques des benchmarks
ne constituent pas de nouvelles exécutions.

## Installation et reproduction

Prérequis : Python 3.12, Git, Node.js 24
et pnpm 11.25.0.

Consulter les guides suivants :

- [Installation](docs/release/INSTALL.md)
- [Guide frontend](frontend/README.md)
- [Guide du code](docs/README.md)
- [Version web](docs/release/PROJECT-24-WEB.md)
- [Les 24 outils](docs/release/OUTILS-24.md)
- [Soutenance](docs/release/SOUTENANCE-30.md)
- [Évaluation](docs/release/BLIND-EVALUATION.md)

## Tests de la version académique

- Frontend : 41 tests réussis.
- Revue de projet : 18 tests réussis.
- Arbitrage console : 1 test réussi.
- Compilation TypeScript réussie.
- Build de production réussi.

Ces résultats correspondent à la version
applicative validée le 27 décembre 2026.

## Limites

La revue d'un dépôt public ne constitue pas
une analyse SAST exhaustive de son code.

Les services hébergés, les bases CodeQL
préconstruites et les poids du modèle ne
sont pas inclus dans l'archive source.

Les propositions ASVS ne constituent pas
une certification de conformité.

