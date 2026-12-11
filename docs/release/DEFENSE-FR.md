# Sujet 24 · Agent de conformité et d’audit de code

## Rapport technique

Le moteur orchestre des analyseurs SAST sur un dépôt et des révisions
explicitement autorisés. Il conserve les observations, leurs références
et l’état de couverture. Le rapprochement A1 à A4 sépare les résultats
d’analyse, les hypothèses, leur vérification et les décisions humaines.

1. **A1, collecte.** Épingler la version et le périmètre, enregistrer les
   résultats et signaler les analyseurs incomplets. L’analyse des chemins
   sensibles est confinée à un rapport restreint.
2. **A2, regroupement.** Rapprocher les observations par emplacement et
   règle et rendre visibles les divergences de gravité.
3. **A3, investigation.** Chercher les preuves et les contrôles pertinents,
   distinguer une citation vérifiée d’une proposition et s’abstenir si
   la source manque. Les appels d’outils et la réflexion restent bornés.
4. **A4, revue.** Donner le dossier et le rapprochement ASVS au réviseur
   nommé. Le journal conserve ses décisions et permet la reprise.

MCP stdio et le bac à sable analytique de type Code as Action sont des
livraisons de l’équipe de Hamza à vérifier dans le runtime commun. Le
travail de Hamza a fourni l’intelligence de catalogue et les modules
du cours. Le frontend React est la contribution de l’équipe frontend
et son raccordement reste soumis au gate navigateur. Ossama a réalisé
l’intégration du backend, les contrôles de publication, la validation
de restauration et la coordination de livraison.

### Résultats et limites

- Cohorte publique CWE-328 de développement, 236 fichiers, 129 positifs
  et 107 négatifs. Union archivée TP 89, FP 0, FN 40, TN 107.
  Hybride local TP 129, FP 0, FN 0, TN 107 sur cette même cohorte.
  Le résultat ne mesure pas la généralisation à un jeu indépendant.
- Les 22 observations Java publiques ont donné 14 groupes, avec huit
  divergences de gravité. CodeQL est resté incomplet avec 12 diagnostics.
  Ces groupes exigeaient une revue humaine.
- Réflexion hébergée, cinq réponses acceptées chez Groq et Gemini.
  Le score du modèle est passé de 7/8 à 5/8 après critique puis à 7/8
  après révision. La vérification indépendante reste distincte. Les
  tentatives OpenRouter 429 et Alibaba 403 n’établissent pas une
  acceptation chez ces fournisseurs.
- DefectDojo, Dependency-Track, l’inventaire, les politiques et la
  télémétrie ont des preuves de portée précise. La CI publique expose
  seulement un statut. La preuve et l’admission restent privées.

## Déroulé de soutenance

| Temps | Démonstration et preuve |
| --- | --- |
| 0–2 min | Définir le Sujet 24, le périmètre et les quatre agents. |
| 2–5 min | Montrer le dossier de fixture, les étapes A1 à A4 et une observation incomplète. |
| 5–8 min | Comparer une proposition et sa vérification, puis consigner la décision d’un réviseur nommé. |
| 8–10 min | Montrer l’admission confinée, les refus hors périmètre et le journal après restauration. |
| 10–12 min | Présenter la cohorte, les limites et les acceptations encore ouvertes. |

Utiliser le mode local hors ligne, une fixture synthétique et les
résultats publics déjà acceptés. En secours, présenter les reçus et des
captures de la fixture. Toute démo MCP, Code as Action ou frontend final
dépend de la preuve d’intégration correspondante. Garder hors écran les
secrets, les rapports privés et les transcriptions des prestataires.

## Démonstration locale en cinq minutes

Lancer `python -m benchmark.rc_guided_demo` dans l'environnement
hors ligne. Choisir Java ou Python. Le scénario crée un dépôt de
démonstration avec une révision Git, deux observations rédigées pour
la classe et une base SQLite temporaire. Montrer les quatre étapes,
les deux gravités et la lecture de la citation liée à la révision.
Saisir par exemple `deferred` pour voir l'événement réellement
enregistré. L'indisponibilité de preuves sémantiques reste visible.

Le scénario n'exécute aucun scanner ni modèle. Présenter les preuves
de scanners, de réflexion et de DefectDojo à partir des reçus validés.
En cas d'échec du direct, utiliser `--fixture java --decision deferred`
pour rejouer le cas hors ligne. Garder l'évaluation sur le nouveau
jeu aveugle en attente d'une sélection et d'une annotation indépendantes.

## Parcours V1 dans le navigateur

1. Ouvrir le tunnel SSH approuvé et accéder à `/workspace` avec le compte réviseur.
2. Choisir le rapport public conservé, ouvrir **Audit jobs**, lancer **Public course MCP**,
   puis actualiser jusqu'à `review_ready`.
3. Déplier les étapes sauvegardées et parcourir collect, correlate, investigate et report.
   Rapprocher les sévérités Semgrep et PMD, puis montrer l'état de preuve et l'applicabilité ASVS.
4. Ouvrir un dossier, différer la décision en explicitant la preuve manquante, puis recharger
   et montrer l'évènement dans l'historique. Faire la comparaison avec le compte lecteur.
5. Présenter séparément les résultats objectifs de R7. Sur huit cas publics, V1 obtient
   8 échecs sur 40 contrôles et V2 en obtient 0 sur 40. Chaque version garde
   16 critères non jugés et l'échantillon contient 8 désaccords entre scanners.
   Cette mesure couvre la projection de preuves et l'abstention documentée.

L'évaluation à l'aveugle sur nouveaux cas, le chronométrage des réviseurs,
l'activation du bac à sable analytique et le raccordement de la nouvelle
interface restent des sujets distincts. Voir la matrice du dossier de preuves
pour les états effectivement observés lors de la livraison.
