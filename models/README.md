# Modèles — ClairLien

| Fichier | Rôle |
|---|---|
| `serving_pipeline.joblib` | **modèle servi** : arbre XGBoost, lecture du texte, régression de mélange, seuil |
| `xgboost_phishing.joblib` | arbre principal, 46 indices bruts (sans le score lexical) |
| `lightgbm_phishing.joblib` | second avis, comparatif |
| `rf_phishing.joblib` | forêt aléatoire, comparatif |
| `char_ngram_pipeline.joblib` | TF-IDF caractères 3–5 + régression logistique |
| `serving_evaluation.json` | chiffres de la chaîne réellement servie : validation, test aveugle, contrôle terrain |
| `field_evaluation.json` | dernier audit terrain (liens réels + liens piégés de contrôle) |
| `external_evaluation.json` | **mesure extérieure** : PhishTank et Tranco, jamais vus à l'entraînement (`scripts/evaluate_external.py`) |
| `evaluation_metrics.json` | métriques de validation et de test aveugle, importance des indices, limites |
| `training_report.md` | rapport d'entraînement en clair |
| `feature_metadata.json` | description des 47 indices : famille, unité, caractère dynamique |

Le modèle servi combine deux signaux séparés puis recalibrés : l'arbre reste
interprétable par SHAP, la lecture lexicale sert de second avis. Détail dans le
rapport, section 5.4.

Rejouer : `python3 scripts/fit_serving_pipeline.py`
