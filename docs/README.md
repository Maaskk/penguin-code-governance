# Guide du code de Penguin

[Accueil du projet](../README.md) · [Déroulé de la soutenance](release/PRESENTATION-24.md)

## Retrouver une fonctionnalité pendant la soutenance

| Question | Fichier à ouvrir | Point de repère |
| --- | --- | --- |
| Où démarre l’interface ? | [main.tsx](../frontend/src/main.tsx) | Routes du tableau de bord et de la revue |
| Comment saisir un nouveau rapport ? | [Evidence.tsx](../frontend/src/pages/Evidence.tsx) | Import local, note du réviseur et export JSON |
| Comment expliquer les 8 divergences ? | [evidence.ts](../frontend/src/lib/evidence.ts) · [Test sur les deux exports](../frontend/tests/evidence.test.mjs) | `readEvidence` et `groupEvidence` |
| Qui a le droit de démarrer une tâche ? | [API des tâches](../deploy/audit_jobs.py) | `create`, accès au dépôt et profil |
| Où passe le travail en arrière-plan ? | [Worker](../deploy/audit_worker.py) | `claim`, `process` et `drain` |
| Où sont les rôles et la priorité ? | [agents.py](../app/agents.py) | `audit`, `deduplicate`, `evaluate` |
| Comment les rôles échangent-ils les preuves ? | [role_workflow.py](../app/role_workflow.py) | `coordinate`, contrôle de révision et abstention |
| Où sont les références ASVS ? | [agents.py](../app/agents.py) | `asvs_assessment` et état des preuves |
| Comment retrouver une preuve ? | [Mémoire](../app/evidence_memory.py) · [Tests](../tests/test_evidence_memory.py) | `remember` et `recall`, isolation entre révisions |
| Comment la décision est-elle conservée ? | [Stockage](../deploy/store.py) · [Cas guidé](../benchmark/rc_guided_demo.py) | Historique et rejet d’une modification périmée |
| Comment vérifier l’identité et la session ? | [Session](../deploy/session_api.py) · [Accès HTTPS](../deploy/ingress.py) | Connexion, origine et cookies |
| Où sont les tests de navigation ? | [Parcours Playwright](../frontend/tests/browser/journey.mjs) | Revue, conflits, droits et affichage mobile |
| Comment isoler le périmètre de CodeQL ? | [GitHub Actions](../.github/workflows/public-codeql.yml) | Entrées du workflow public et artefacts |

## Lire les résultats

- [Protocole Juliet](research/juliet-protocol.md) et [suivi de cohorte](research/juliet-digest-followup.md)
- [Comparaison indépendante](release/BLIND-EVALUATION.md)
- [Ressources du cours](course/README.md)
- [Documentation de l’interface](../frontend/README.md)

Les documents de recherche décrivent des expériences datées. Pour une exécution donnée, vérifier le commit, les outils, la couverture et les décisions dans son reçu.
