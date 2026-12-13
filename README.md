# ClairLien

**Vérifiez un lien. Comprenez pourquoi.**

Outil d'analyse de liens piégés (hameçonnage) qui explique chacune de ses
décisions en français, à partir de l'adresse seule — sans jamais ouvrir la page.

Projet de Fin de Module · ENSA Béni Mellal · Filière IA & Cybersécurité · Année
universitaire 2026-2027

---

## Ce que fait le système

| | |
|---|---|
| **Entrée** | une adresse web, ou jusqu'à 100 adresses d'un coup |
| **Analyse** | 47 indices en cinq familles : forme du texte, structure, ruses de marque, réputation du domaine, comportement du site |
| **Sortie** | un verdict gradué, les trois signes décisifs en français, le découpage de l'adresse, la chaîne hôte → domaine → marque et la conduite à tenir ; en lecture analyste, le score, le seuil, l'avis des quatre modèles, les familles d'indices et la réponse brute |
| **Durée** | 60 à 80 ms pour la chaîne complète, cache chaud (mesure du 11 décembre 2026) |

## Résultats mesurés

Deux mesures, et il faut lire les deux.

**Sur le corpus du projet** — 94 627 adresses, dont 1 000 jamais vues pour le test
aveugle :

| Jeu d'évaluation | F1 | Précision | Rappel | Fausses alertes | Brier |
|---|---|---|---|---|---|
| Validation — 15 352 liens, domaines disjoints | 0,9782 | 0,9950 | 0,9620 | 0,20 % | 0,0091 |
| **Test aveugle — 1 000 liens jamais vus** | **0,9940** | 1,0000 | 0,9880 | **aucune** | 0,0037 |

**Sur des données extérieures** — 2 000 liens réels de PhishTank et 2 000 domaines
Tranco, jamais vus à l'entraînement (`python3 scripts/evaluate_external.py`) :

| Jeu extérieur | Détecté | Annoncé « à vérifier » | Manqué |
|---|---|---|---|
| PhishTank, tirage A (liens piégés réels) | **50,6 %** | 40,9 % | 8,5 % |
| PhishTank, tirage B (contrôle de stabilité) | **51,5 %** | 38,4 % | 10,1 % |
| Tranco, rangs 1 à 10 000 (sites à ne pas alerter) | 0,8 % de fausses alertes | — | — |
| Tranco, rangs 10 000 à 100 000 | 3,3 % de fausses alertes | — | — |

Autrement dit : la chaîne fonctionne, et le rappel réel est de **un lien piégé sur
deux**. 41 % des liens de PhishTank vivent sur une plateforme grand public
(Docs, raccourcisseur, formulaire en ligne) où l'URL seule ne contient aucun
signal : l'outil les annonce « à vérifier » plutôt que « sain ». Le pouvoir de
séparation reste correct (AUC 0,857), c'est le seuil servi qui privilégie la
prudence contre les fausses alertes.

Contrôle de terrain : sur 115 adresses légitimes d'usage courant, jamais vues à
l'entraînement, 2 sont signalées à tort (**1,7 %**). C'est une anecdote, pas une
preuve, et elle est présentée comme telle.

Les limites sont écrites dans le rapport (sections 5.7 et 5.8) : 12 853 négatifs
générés sur 79 275, un seul lot de test aveugle, aucun test adversarial, huit
indices « site » d'importance apprise nulle.

## Démarrer

```bash
pip install -r requirements.txt
python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000
# ouvrir http://127.0.0.1:8000
```

L'interface tient en deux écrans — *Vérifier un lien* et *Analyser un lot* — et en
deux lectures : **Utilisateur** (une phrase d'action, trois raisons en clair, aucun
chiffre technique) et **Analyste** (score, seuil, avis des modèles, familles
d'indices, signatures et réponse brute). Le basculement se fait en haut à droite ou
avec la touche `m` ; il n'est pas conservé d'une session à l'autre.

Sous le champ d'analyse, un replié propose des liens de test : les quatre verdicts,
puis un lien par dizaine de risque, de 0 à 100 %. Les douze cas de test complets
sont dans `docs/tests/cas_de_test.txt`, à coller dans l'onglet « lot ». Le bouton
d'export du lot télécharge un vrai fichier CSV, avec une case pour ne garder que
les cas critiques.

Vérifier l'installation et le code :

```bash
pip install -r requirements.txt -r requirements-dev.txt
python3 -m pytest tests/ -q      # 30 tests
make                             # ou : liste des raccourcis (serve, test, audit, pdf…)
```

## Rejouer l'entraînement

```bash
python3 scripts/collect_real_legit.py       # URL réelles de sites légitimes
python3 scripts/build_corpus_v4.py          # corpus + découpage par hôte
python3 scripts/train_enriched.py           # modèles + métriques de validation
python3 scripts/fit_serving_pipeline.py     # calibration + seuil de décision
python3 scripts/evaluate_serving.py         # chiffres de la chaîne réellement servie
python3 scripts/refresh_shap.py             # importance des indices
python3 scripts/evaluate_external.py        # mesure extérieure : PhishTank + Tranco
```

Compte environ 35 minutes sur deux cœurs. Le corpus et les modèles sont déjà
présents : ces scripts servent à vérifier, pas à démarrer.

## Organisation

```
app/            API (server.py) et interface (static/index.html, ressources)
src/            extraction des indices, explicabilité, résolution réseau
models/         modèles sérialisés, métriques, rapport d'entraînement
data/           corpus, découpages, référentiels de réputation
scripts/        construction du corpus, entraînement, calibration, évaluation
outils/         audit de l'interface (65 contrôles Playwright)
tests/          tests automatisés (pytest, 30 tests)
docs/           rapport, présentation, spécifications, cas de test, dépôt
archives/       ancienne interface, hors dépôt, conservée pour comparaison
```

## Documentation

- **`docs/rapport/RAPPORT_ClairLien.pdf`** — rapport de projet, 21 pages (couverture et table des matières comprises)
- **`docs/presentation/PRESENTATION_ClairLien.pdf`** — support de soutenance, 19 diapositives (sommaire et transitions comprises)
- **`docs/presentation/PRESENTATION_ClairLien_courte.pdf`** — la même source sans les transitions, 12 diapositives
- **`docs/tests/cas_de_test.md`** — les douze liens de démonstration, un lien par verdict et un lien par dizaine de risque, avec leurs scores mesurés
- **`docs/depot/AUTOEVALUATION_honnete.md`** — ce qui ne marche pas encore, chiffré, avec la marche à suivre pour y remédier
- Les trois PDF sont compilés depuis les sources `.tex` du même dossier.

L'accueil annonce la limite de l'outil avant la première analyse : l'analyse ne
voit que la forme de l'adresse, repère environ la moitié des liens piégés déjà
connus de PhishTank, et se trompe sur moins de 1 % des domaines légitimes bien
classés. Un doute affiché n'est pas une preuve, un feu vert n'est pas une garantie.

Vérifications : `python3 outils/audit_interface.py` rejoue 65 contrôles sur
l'interface (serveur démarré, Playwright installé) ; `python3 scripts/capture_screens.py`
régénère les captures et `scripts/clean_workspace.sh` supprime les fichiers de
travail avant archivage. `python3 outils/verifier_pdf.py` relit les trois PDF et
refuse tout caractère hors police ou toute référence non résolue (« ?? ») : c'est
ce contrôle qui attrape les guillemets cassés avant qu'un lecteur ne les voie.

## Vie privée

Aucune adresse analysée n'est conservée : rien n'est écrit sur disque pendant une
analyse, le cache de réputation ne vit qu'en mémoire du processus. L'outil n'ouvre
jamais la page inspectée. La seule requête sortante est la résolution DNS du
référentiel de réputation : elle ne transmet que le nom de domaine enregistré,
jamais l'adresse complète, et se désactive par `CLAIRLIEN_NETWORK_LOOKUP=0`.
Les scripts d'évaluation, eux, peuvent persister ce cache dans
`data/geoip_cache.json` en posant `CLAIRLIEN_PERSIST_CACHE=1` : c'est un choix de
script, jamais celui du service.

## Contribuer

Le dépôt se clone puis tourne sans configuration : le corpus et les modèles sont
versionnés (96 Mo, aucun fichier au-delà de 25 Mo, donc pas besoin de Git LFS).
Les conventions — français, aucun chiffre qui ne sorte d'un script, palette et
absence de `localStorage` — sont décrites dans `CONTRIBUTING.md`. Avant d'ouvrir
une demande de fusion : `pytest` et l'audit d'interface doivent passer.

## Licence et citation

Code sous licence MIT (`LICENSE`). Les données gardent leur licence d'origine :
Phishing.Database, Tranco et Majestic pour les référentiels de réputation. Voir
`CITATION.cff` pour citer le projet.

## Auteur

**KPADENOU Kossi Roland**, filière Intelligence Artificielle & Cybersécurité,
ENSA Béni Mellal.

Encadrement : **Pr. Abdelhadi Zineddine**, ENSA Béni Mellal, Laboratoire IACS.
