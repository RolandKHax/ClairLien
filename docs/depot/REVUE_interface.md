# Revue de l'interface — ce qui a été ajouté

Les deux brouillons d'avis reçus décrivaient des manques dont une partie existait
déjà dans l'interface (annonces vocales, lignes du lot cliquables, avertissements
contextuels, copie du résumé, exemples chargés depuis l'API). Une seule interface
est livrée : `app/static/index.html`, servie sur `/` par `app/server.py`. Aucune
variante parallèle n'est conservée.

## Points des brouillons vérifiés comme déjà faits

| Reproche | Réalité dans le fichier joint |
|---|---|
| Pas d'annonce vocale des résultats | `aria-live` présent sur `#result` et `#batchResult` |
| Lignes du lot non cliquables | `rowlink` appelait déjà `check()` au clic |
| Avertissements du modèle non affichés | `verdict_caveat` et `contextual_warnings` déjà rendus |
| Pas de copie du verdict | bouton « Copier le résumé » déjà présent |
| Exemples codés en dur | déjà chargés par `/api/sample-urls` |

## Vrais manques, désormais comblés

1. Presets ignorés au démarrage : `/api/presets` était appelé puis jeté.
2. Aucun partage d'un verdict, aucun moyen de le transmettre.
3. Jauge du seuil absente : le score et le seuil n'étaient pas reliés visuellement.
4. Lot non trié, non filtrable, export unique.
5. Impossible de coller un courriel pour en extraire les liens.
6. Aucune adresse désarmée (`hxxps`) pour transmettre un lien dangereux.
7. Limites du modèle jamais énoncées à l'utilisateur.

## Décisions prises

- **Pas d'historique persistant** : contredit la promesse « rien n'est écrit sur
  disque ». Le dernier verdict et le lot restent en mémoire d'onglet.
- **Pas de thème sombre persistant** : la bascule existe et fonctionne, mais le
  choix n'est pas mémorisé d'une visite à l'autre — la règle du projet interdit
  `localStorage`. On revient donc au thème clair à chaque chargement, et c'est
  assumé plutôt que contourné par un cookie.
- **Pas de lien profond `/​?url=` sur l'accueil** : la démonstration doit commencer
  par un champ vide ; le paramètre n'est lu que pour rouvrir un verdict partagé.
- **Aperçu « verdict à transmettre » en HTML**, pas en image : réutilisable pour
  une capture d'écran sans dépendance PDF.

## Vérifications exécutées

- `pytest tests/ -q` → 13 passés.
- Navigateur (Playwright, 1400 px et 390 px) : aucun débordement horizontal,
  aucune erreur de console ; jauge, copie, désarmement, partage, extraction de
  courriel, filtre et tri du lot exercés sur les douze cas de test.
- Export : « Exporter en CSV » télécharge `clairlien-lot.csv` (12 lignes) ; avec la
  case « Seulement les cas critiques », `clairlien-lot-critiques.csv` (7 lignes,
  toutes critiques, ordre décroissant). La copie dans le presse-papiers a été retirée :
  un seul chemin d'export, le fichier téléchargé.
- `/?url=…` rouvre bien le verdict ; une adresse invalide affiche le message
  français renvoyé par l'API.
