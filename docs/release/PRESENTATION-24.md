# Penguin · Projet 24

## Démonstration en direct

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
