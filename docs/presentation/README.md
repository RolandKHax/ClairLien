# Support de soutenance

| Fichier | Rôle |
|---|---|
| `PRESENTATION_ClairLien.tex` | source Beamer, format 16:9, 19 diapositives |
| `PRESENTATION_ClairLien.pdf` | 19 diapositives (version complète) |
| `PRESENTATION_ClairLien_courte.tex` | même source, transitions retirées : 12 diapositives |
| `PRESENTATION_ClairLien_courte.pdf` | 12 diapositives, si le temps de parole est serré |
| `logos/`, `figures/` | logos institutionnels et figures (isolées, sans cadre) |

## Déroulé

| # | Diapositive | Idée portée |
|---|---|---|
| 1 | Couverture | wordmark, titre, filière, année, logo de l'école en pied |
| 2 | Sommaire | les sept sections, en deux colonnes |
| 3 | Transition 01 | **Le problème** : un lien crédible n'est pas un lien sûr |
| 4 | Le problème | un lien qui *semble* légitime, et des outils muets |
| 5 | Transition 02 | **Ce qu'on livre** : un verdict, ses preuves, la conduite à tenir |
| 6 | Ce qu'on livre | trois chiffres, puis décider / prouver / agir |
| 7 | Comment ça marche | la chaîne de traitement en un schéma |
| 8 | Ce que l'on observe | familles d'indices, et le corpus qui a changé les chiffres |
| 9 | Transition 03 | **Ce qu'on observe, et ce que ça vaut** |
| 10 | Résultats mesurés | validation, test aveugle, terrain |
| 11 | Transition 04 | **Expliquer la décision** |
| 12 | Expliquer | contributions exactes, phrases en français |
| 13 | Transition 05 | **L'application** |
| 14 | L'application | l'accueil et le verdict, à l'écran |
| 15 | Par lot et par API | douze adresses mêlées, triées et filtrables, export CSV |
| 16 | Transition 06 | **Ce que le projet ne fait pas** |
| 17 | Accomplissements et perspectives | deux colonnes, deux points chacune |
| 18 | Transition 07 | **Conclusion** |
| 19 | Remerciements | page pleine, sans titre : « Merci de votre attention » |

## Deux versions, une seule source

La version complète compte 19 diapositives et suit les sept sections du rapport,
transitions comprises. Si la soutenance impose un temps plus court,
`PRESENTATION_ClairLien_courte.tex` recompile la même source sans les sept
diapositives de transition : il reste 12 diapositives, sommaire et couverture
comprises.

## Parti pris de mise en page

- Une idée par diapositive ; 19 au total, transitions et sommaire compris.
- Un seul accent de lecture (marine `#1B4D74`), le doré `#A8812F` réservé au repérage : sommaire, transitions, logo ; filets de 0,5 pt.
- Pas de blocs colorés, pas d'icônes décoratives, pas de jargon dans les titres.
- Les figures sont des captures réelles de l'application, recadrées sur le bloc utile, sans cadre ajouté.
- Aucun tiret cadratin ni caractère hors de la police Helvetica (rendu garanti).
- Chiffres identiques au rapport ; toute limite mesurée reste écrite noir sur blanc.

Compiler : `pdflatex PRESENTATION_ClairLien.tex` (deux passes), ou
`tectonic -X compile PRESENTATION_ClairLien.tex`.
