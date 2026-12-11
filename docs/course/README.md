# R5 — passation à Ossama
Branche de travail `hamza/r5-course-alignment` depuis `dc6fe8c4b4bed6efcbf460d40f41baa16c00baf4`. Code testé : `56f0c763c60ca3543cebc9c3032ae0375011a0e6`. Le 10 décembre, la cible integration/r1-platform avait avancé de 13 commits jusqu’à `ca52271b2228f56ee6e98a6b2ddfb0151223bdf1`. Le nouveau plan de release inclut la revue de cette livraison dans B06. Les tests ci-dessous ont porté sur le code R5 à sa base spécifiée. La validation commune sur la tête d’intégration reste à faire.

## Démonstration reproductible
Sur Windows avec Python 3.12 et un environnement neuf, depuis la racine :

```powershell
python -m venv D:/Downloads/Penguin/envs/course-r5-demo
$py = 'D:/Downloads/Penguin/envs/course-r5-demo/Scripts/python.exe'
& $py -m pip install -r docs/course/requirements-mcp-win312.txt
& $py -m pip check
& $py -m app.course_mcp.client
& $py -m benchmark.course_mcp_trace
& $py -m benchmark.course_demo --sandbox
& $py -m benchmark.course_analytics
& $py -m benchmark.course_reflection NOUVEAU_REPERTOIRE
& $py -m unittest discover -s tests -p 'test_course_*.py' -v
```

Le verrou est spécifique à Windows/Python 3.12. Le runner vérifie l’identifiant exact de l’image Python locale avant Docker et refuse son téléchargement. Sans cette image, retirer `--sandbox` pour rejouer le chemin MCP et le calcul de référence. Ce dernier ne constitue pas un test de conteneur.

## Contrat d’intégration
Le producteur est `benchmark.sast_feedback_baseline` à la base spécifiée, sur le dépôt public OWASP BenchmarkJava à `cf1a3e951c25e07dee587d5d6f5474f22f81928c`. Reproduction sur POSIX privé avec les dépendances historiques et les artefacts Git à octets identiques : `python3 -m benchmark.sast_feedback_baseline CHEMIN_DU_DEPOT_PUBLIC_EPINGLE`. Le fichier livré [public-baseline.json](public-baseline.json) a été produit par ce programme. Le digest sémantique épinglé est `c0510f9b70e0148cafbd2f17dda7b54028c173c48760d93a8695e5333c97777c` (JSON canonique, clés triées). Un nouveau reçu, même valide, demande une nouvelle admission explicite avant son utilisation. La JVM manquait lors de ce replay : les huit retours source sont insuffisants, aucune conclusion sur le but cryptographique.

| Entrée ou action | Résultat et limites |
|---|---|
| Lecture locale du reçu | Schéma appsec.sast-feedback-baseline.v1, maximum 64 Kio, digest autorisé, vérification du hash de chaque retour et de son replay |
| list_review_cases | Offset 0–8, limite 1–8, identifiants triés, total, digest |
| inspect_case_evidence | Identifiant 24 hex et digest 64 hex. Renvoie uniquement niveaux, priorité initiale, statut source/ASVS et revue humaine |
| compare_scanner_levels | Les deux niveaux d’origine et le désaccord. Aucun accès réseau, chemin ou requête de scanner |
| Ressource ou prompt | appsec://audit/summary, appsec://audit/cases/{case_id}, review_asvs |
| Erreurs | Reçu non admis, divergence du digest, cas inconnu, schéma invalide, limite dépassée, outil inconnu ou rejeté. SDK : erreurs de transport/expiration distinctes. Trame supérieure à 8 Kio : fermeture |
| Sortie démo | [public-demo.json](public-demo.json) conserve V1, V2, l’absence de critique de ce reçu et l’absence de décision humaine. Le tableau transmis au conteneur utilise des jetons anonymes |
| Hôte futur | Utiliser `connect()` puis `call(session,name,args)` dans le processus autorisé. L’intégration de ce client dans la boucle de fournisseur d’Ossama reste à vérifier |

## Résultats enregistrés
- MCP 1.30.0 et Pydantic 2.14.4. 18 tests, deux clients, trois primitives. [Trace](trace.json) : onze réponses corrélées, protocole négocié 2025-11-25. Voir [MCP](MCP.md).
- Analytique : 14 tests, dont vérification dans le conteneur du seul périphérique réseau lo, UID 65534, racine non inscriptible et absence du socket Docker. Trois appels locaux et un script isolé donnent les mêmes nombres. Une épreuve distincte échoue sur une colonne absente. Voir [mesures](analytics-run.json) et [isolation](ANALYTIQUE.md).
- Évaluation : 12 tests. Un exemple composé, cinq critères objectifs mesurés pour chaque rapport, deux critères qualitatifs sans juge par rapport. V1 présente quatre erreurs, V2 zéro. [Résultat et provenance](reflection-example/evaluation.json), [grille](EVALUATION.md), [visuel initial](reflection-example/V1.svg) et [visuel révisé](reflection-example/V2.svg). Critique visuelle scriptée. Vision réelle, juge humain indépendant et bénéfice sur données inédites non évalués.
- Adaptateur public : cinq tests dont lecture de tous les cas par le protocole. L’exécution complète avec Docker retrouve huit désaccords sur huit et huit évaluations de source inconnues.
- Sur la révision de code ci-dessus, 49/49 nouveaux tests ont réussi en 12,963 s sur Windows. Régression historique sous WSL/Python 3.12, 61 tests découverts en 5,693 s, 59 réussites, deux tests Java ignorés faute de JDK. Aucun échec au dernier passage. Aucun modèle ou scanner lancé par les nouveaux tests. Aucun service payant configuré.

Commande de régression sur une copie POSIX privée de l’archive Git exacte (le chemin des dépendances peut être adapté) :

```bash
export PYTHONPATH="$PWD/tests:/mnt/d/Downloads/Penguin/envs/r2-linux"
python3 -m unittest -v tests.test_severity tests.test_product_r3_runtime tests.test_product_review_api tests.test_product_investigation tests.test_dependency_followup tests.test_hosted_investigation tests.test_product_investigation_job tests.test_sast_feedback_baseline
```

Premiers essais conservés localement : le checkout Git Windows avait converti en CRLF les deux SARIF, ce qui a déclenché le garde de digest. Une archive de la révision Git a préservé les octets d’origine. Un premier lancement groupé des régressions ne trouvait pas trois imports de tests voisins. Le passage final ajoute le répertoire tests au chemin du harnais. Aucun garde du moteur n’a été assoupli. La matrice lourde de scanners n’a pas été relancée.

## Carte du code et suites
- `app/course_mcp/receipt.py`, `server.py`, `client.py` et `benchmark/course_mcp_trace.py` : admission, publication, hôte SDK, second client.
- `app/course_analytics/sandbox.py`, `benchmark/course_analytics.py` : validation des entrées, confinement, agrégation indépendante et mesures.
- `app/course_analytics/evaluation.py`, `benchmark/course_reflection.py`, `docs/course/reflection-fixtures/` : schémas de rapports, masquage des variantes, rubriques, graphiques.
- `benchmark/course_demo.py` relie le reçu public, MCP et l’analytique. Les quatre modules `tests/test_course_{mcp,analytics,reflection,demo}.py` vérifient ces frontières.
- Commits : `ce26356` MCP, `ac7135b` analytique, `0c9f5de` évaluation, `56f0c76` démo et vérifications de protocole.
- [Architecture et questions de soutenance](DEFENSE.md). Pour la revue : reproduire la démo, comparer aux fichiers JSON, puis exécuter un test d’intégration de l’hôte sur le code actuel d’Ossama. La disponibilité d’un fournisseur et son autorisation financière sont des décisions distinctes.

R4 reste une livraison indépendante ([PR #10](https://github.com/Maaskk/penguin-code-governance/pull/10), tête `bcf2686`, base R3). Ses modules intelligence_evidence_common, intelligence_coverage, intelligence_feed_preflight et intelligence_tool_evidence ne sont pas importés par R5. Les 195 tests et 59 vecteurs R4 sont les résultats historiques de sa passation. Aucun commit R4 n’a été repris ici.
