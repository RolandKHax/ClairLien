# Checklist de dépôt — 29 octobre 2026

## 1. Rapport

- [x] `docs/rapport/RAPPORT_ClairLien.tex` — source LaTeX, 21 pages compilées
- [x] `docs/rapport/RAPPORT_ClairLien.pdf` — compilé (21 pages, dont les sections « Intervenir sur un verdict », « Deux lectures, une seule vérité » et « Les défauts trouvés et corrigés à l'audit »), prêt à déposer
- [x] `docs/rapport/logos/` et `docs/rapport/figures/` — logos et captures utilisés
- Complément : les quatre fiches `docs/specifications/` (livret, architecture, méthode, application)

## 2. Codes, scripts et données

- [x] `README.md`, `requirements.txt`
- [x] `app/` — API et interface
- [x] `src/` — extraction, explicabilité, résolution réseau
- [x] `models/` — modèles sérialisés, métriques, rapport d'entraînement (31 Mo)
- [x] `data/` — corpus, découpages, données brutes (41 Mo)
- [x] `scripts/` — les quatre étapes de la chaîne
- [x] `tests/` — 30 tests, tous passants (dont la validation des adresses saisies et les garde-fous de l'audit)
- [x] `docs/rapport/figures/` et `docs/presentation/figures/` — captures utilisées dans les trois PDF
- [x] `pip install -r requirements.txt` — vérifié dans un environnement vierge ; `requirements-dev.txt` ajouté pour les tests
- [ ] Archive produite : `ClairLien_depot_NOM_Prenom.zip`

## 3. Vidéo

- [ ] Enregistrer avec `VIDEO_Scenario.md` (2 min 30)
- [ ] Nommer `ClairLien_Demo_NOM_Prenom.mp4`, moins de 100 Mo

## 4. Espaces réservés à compléter avant le dépôt

Le rapport est complet sur le fond, mais deux éléments ne peuvent pas être
produits ici : ils dépendent de l'étudiant.

| Élément | Où | À fournir |
|---|---|---|
| Prénoms et noms | page de garde du rapport, champ « Encadré par » | **fait** : KPADENOU Kossi Roland / Pr. Abdelhadi Zineddine, PDF recompilés |
| Attestation signée | `docs/depot/ATTESTATION.md` | signature manuscrite ou scannée |
| Archive de dépôt | racine | `ClairLien_depot_NOM_Prenom.zip` (voir la commande ci-dessous) |

```bash
# archive de dépôt, sans les caches ni les paquets
zip -r ClairLien_depot_NOM_Prenom.zip . \
  -x "*/__pycache__/*" "*/.pytest_cache/*" "*.pyc" "*.deb" "*/node_modules/*"
```

## 5. Ce qui ne peut pas être fait depuis cet environnement

- **Vidéo** : l'enregistrement d'écran avec voix suppose un micro et une session
  humaine. Le scénario minuté existe (`VIDEO_Scenario.md`), il reste à tourner.
- **Signature** de l'attestation, **prénoms** sur la page de garde, **archive**
  nommée : trois gestes qui engagent l'auteur, pas la machine.
- **Vérification sur un autre poste** : elle sera à refaire chez vous, une
  installation validée ici ne garantit pas la vôtre.

## Points vérifiés avant dépôt

| Contrôle | État |
|---|---|
| Le rapport cite les chiffres du modèle réellement servi | oui — F1 0,9940 sur test aveugle, 1,7 % de fausses alertes sur 115 liens réels |
| Les chiffres de l'interface et du rapport concordent | oui — même source `models/evaluation_metrics.json` |
| Aucune mention de « VirusTotal » ni de métrique périmée | oui |
| Latence annoncée en accord avec la mesure | oui : 60 à 80 ms cache chaud (remesure du 11 décembre 2026), la cible de 50 ms est signalée comme non tenue |
| Aucune URL conservée pendant une analyse | oui — vérifié dans `server.py` et `xai_explainer.py` |
