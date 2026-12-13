# Code source — ClairLien

| Fichier | Rôle |
|---|---|
| `serving.py` | chaîne de scoring réellement servie : mélange, garde-fou lexical, seuil — partagée par l'API et l'évaluation |
| `feature_extractor.py` | extraction des 47 indices et découpage anatomique de l'adresse |
| `xai_explainer.py` | moteur d'analyse : score, attribution SHAP, phrases en français, découpage de l'adresse |
| `infrastructure.py` | résolution DNS bornée, avec cache — n'est plus appelée par l'interface livrée |
| `train_pipeline.py` | génération du corpus initial et premier entraînement (historique) |

La chaîne de production actuelle passe par `scripts/`. Les deux fichiers
« historiques » ne sont plus utilisés par l'application : ils documentent la
première version du projet.
