# Livret du projet — ClairLien

### Vérifiez un lien. Comprenez pourquoi.

**Détection de liens piégés avec explications**
ENSA Béni Mellal · Filière IA & Cybersécurité · Année Universitaire 2026-2027

---

## En bref

ClairLien répond à deux questions. *Ce lien est-il piégé ?* Et surtout :
*qu'est-ce qui doit m'alerter ?* L'outil analyse une adresse, donne un verdict et
explique en français où se cache le piège.

L'analyse ne demande jamais d'ouvrir la page : tout se fait sur l'adresse et sur
des référentiels publics. Une analyse complète prend entre 70 et 140
millisecondes selon la longueur de l'adresse et l'attribution SHAP.

## Les trois documents

1. **[Architecture](./01_Architecture.md)** — ce que l'on observe dans un lien, et pourquoi 47 indices.
2. **[Méthode et résultats](./02_Pipeline.md)** — comment le modèle apprend, ce qu'il réussit et ses limites.
3. **[Application](./03_Dashboard.md)** — les deux écrans, les deux lectures, l'API.

Le **rapport complet** (`docs/rapport/RAPPORT_ClairLien.pdf`) reste le document de
référence ; ces fiches en sont le résumé opérationnel.

## Lancer la démonstration

```bash
pip install -r requirements.txt
python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000
# http://127.0.0.1:8000
```

Douze cas sont proposés dans l'interface : six liens piégés, six liens légitimes, et quatre liens réels tirés du jeu de test aveugle.

## Chiffres clés

Corpus de 94 627 liens, dont 22 753 de phishing réellement observés et
40 823 adresses légitimes collectées sur 1 900 sites réels.

| Jeu d'évaluation | F1 | Fausses alertes |
|---|---|---|
| Validation (15 352, domaines disjoints) | 0,9782 | 0,20 % |
| **Test aveugle (1 000 jamais vus)** | **0,9940** | **aucune** |
| **Contrôle terrain (115 liens légitimes réels)** | — | **1,7 %** |
| Rappel terrain (15 liens piégés) | 1,0000 | — |

Le contrôle terrain est la mesure la plus parlante : il porte sur des liens
réels d'usage courant, jamais vus à l'entraînement. Le détail des réserves
figure dans la fiche 02 et dans le rapport.
