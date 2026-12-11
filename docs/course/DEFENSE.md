# Architecture R5 et questions de soutenance
```mermaid
flowchart LR
  R[Reçu public vérifié du projet 24] --> P[Admission par digest et projection]
  P --> M[Serveur MCP stdio]
  H[Hôte SDK ou client JSON-RPC] --> M
  M --> H
  H --> T[Table anonyme de huit cas]
  T --> D[Docker local et vérificateur déterministe]
  F[Deux rapports rédigés et une référence] --> E[Grille binaire et graphiques SVG]
  V[Modèle vision facultatif · non testé] -.-> E
  L[Modèle natif d’Ossama · branche distincte] -.-> H
  U[Décision humaine] -.-> H
  classDef external fill:#E53E3E,color:white
  classDef model fill:#4A5568,color:white
  classDef tool fill:#38A169,color:black
  classDef human stroke-dasharray:4 4
  class R,F external
  class L,V model
  class P,M,H,T,D,E tool
  class U human
```

**Qui choisit ?** Le serveur expose les outils, les ressources et le prompt. Le client découvre leur schéma et l’hôte autorise l’appel. Un menu JSON personnalisé interprète une valeur dans le contenu d’une réponse. Un appel natif utilise le champ structuré d’appel d’outil du fournisseur. Le test R5 est indépendant du fournisseur.

**MCP ou REST ?** MCP définit découverte et primitives communes. Une ressource identifie des données à lire, un outil exécute une opération, un prompt est choisi par l’utilisateur. JSON-RPC associe requête et réponse par identifiant. Stdio transporte les messages localement. Streamable HTTP et l’ancien HTTP+SSE relèvent des transports distants.

**Plan typé ou Code as Action ?** Un plan énumère des étapes et leurs arguments. Ici une expression Python compose plusieurs agrégations dans une image locale sans réseau ni volume de l’hôte, avec ressources bornées. Une seconde implémentation vérifie les nombres. L’interpréteur ne décide pas de la sévérité.

**Réflexion ou retour externe ?** Une critique interne relit un résultat. Un vérificateur de source ou un calcul indépendant ajoute une observation. Le résultat peut demeurer incertain. Une conformité ASVS ou une correction automatique nécessiterait des preuves supplémentaires et une décision autorisée.

**Quelle topologie ?** La chaîne fixe facilite la reproduction. Le superviseur peut demander un complément. Une hiérarchie ajoute des niveaux de délégation et un maillage augmente le coût de coordination. L’équipe peut illustrer ces alternatives sans prétendre les avoir toutes exécutées.

**Comment comparer les prompts ?** Zéro, un ou plusieurs exemples modifient le contexte. Figer les mêmes cas et références, masquer les variantes, employer des critères indépendants, mesurer temps et jetons réellement observés. Une comparaison par paires devrait aussi inverser l’ordre. Un seul rapport construit ne permet aucune estimation de précision sur une population.
