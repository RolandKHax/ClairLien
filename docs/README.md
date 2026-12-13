# Documentation — ClairLien

| Dossier | Contenu |
|---|---|
| [rapport/](./rapport/) | rapport de projet, source LaTeX et PDF, 18 pages |
| [presentation/](./presentation/) | support de soutenance (deux versions), source Beamer et PDF |
| [tests/](./tests/) | les douze cas de test et leurs scores mesurés |
| [specifications/](./specifications/) | quatre fiches courtes : livret, architecture, méthode, application |
| [depot/](./depot/) | checklist de dépôt, scénario de la vidéo, attestation, revue d'interface, autoévaluation honnête, guide de publication GitHub |

## Ce qu'on ouvre selon le besoin

| Besoin | Fichier |
|---|---|
| Lire le projet en entier | `rapport/RAPPORT_ClairLien.pdf` |
| Préparer la soutenance | `presentation/PRESENTATION_ClairLien.pdf` (19 diapos) ou `..._courte.pdf` (12 diapos) |
| Savoir ce qui ne marche pas encore | `depot/AUTOEVALUATION_honnete.md` |
| Vérifier un chiffre | `rapport/` section 5, ou `../models/evaluation_metrics.json` |
| Rejouer les cas de démonstration | `tests/cas_de_test.txt`, puis `python3 ../scripts/run_test_cases.py` |
| Comprendre l'outil en cinq minutes | `specifications/` |

## Compiler soi-même

Les deux documents s'écrivent en LaTeX standard et se compilent sans package
propriétaire :

```bash
# rapport
cd rapport && pdflatex RAPPORT_ClairLien.tex   # deux passes pour le sommaire

# présentation
cd presentation && pdflatex PRESENTATION_ClairLien.tex
```

Sur Overleaf : importer le `.tex` avec son dossier `logos/` (et `figures/` pour
la présentation), puis recompiler. Aucun fichier de classe externe n'est requis.
