# Rapport d'entraînement ClairLien v3

Corpus : 94,627 URLs, 36,508 hostnames distincts (71,874 légit / 22,753 phishing).

## Validation (hostnames disjoints)

| Modèle | F1 | Précision | Rappel | FPR | AUC | Seuil |
|---|---|---|---|---|---|---|
| XGBoost (Hybride Complet : URL + NLP + Domaine/DOM) | 0.9596 | 0.9758 | 0.9439 | 0.0099 | 0.9961 | 0.69 |
| XGBoost (Mode Statique Rapide : URL + NLP seuls) | 0.9605 | 0.9761 | 0.9454 | 0.0098 | 0.9958 | 0.70 |
| LightGBM (Hybride Complet : URL + NLP + Domaine/DOM) | 0.9643 | 0.9765 | 0.9524 | 0.0097 | 0.9961 | 0.69 |
| Random Forest (Hybride Complet : URL + NLP + Domaine/DOM) | 0.9624 | 0.9896 | 0.9367 | 0.0042 | 0.9970 | 0.69 |
| Branche NLP seule (TF-IDF Char N-Grams) | 0.9078 | 0.9571 | 0.8633 | 0.0164 | 0.9871 | 0.50 |

## Test externe aveugle (1000 URLs, 985 hostnames jamais vus)

| Modèle | F1 | Précision | Rappel | FPR | AUC | Brier |
|---|---|---|---|---|---|---|
| Complet (43) | 0.9807 | 0.9938 | 0.9680 | 0.0060 | 0.9994 | 0.0127 |
| Statique (35) | 0.9818 | 0.9939 | 0.9700 | 0.0060 | 0.9992 | 0.0135 |
| NLP seul | 0.9423 | 0.9912 | 0.8980 | 0.0080 | 0.9922 | 0.0419 |

## Jeu terrain (liens légitimes d'usage courant, jamais vus)

3 fausses alertes sur 64 liens (4.7 %), score médian 0.5/100.


## Limites assumées

- Les colonnes dynamiques (âge du domaine, DNS, TLS, DOM) ne sont pas renseignées dans ce corpus : le mode complet n'apporte aucun gain démontré.
- Une partie des liens piégés est fabriquée (sous-domaine de marque, typosquat, IP nue, tunnel) : elle sert la couverture, pas la mesure de généralisation.
- Pas de validation temporelle (train J-30 / test J-0) : la dérive n'est pas mesurée.
- Le test externe fait 1000 URLs d'un seul lot Phishing.Database du jour.
- Les liens légitimes proviennent des sitemaps de 1 200 domaines : les sites sans sitemap, les pages derrière authentification et les intranets sont absents.
