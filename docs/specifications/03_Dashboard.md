# Application

## Deux écrans, deux lectures

L'interface tient en deux écrans — *Vérifier un lien* et *Analyser un lot* — et en
deux niveaux de lecture, commutables d'un bouton en haut à droite.

| Écran | Contenu |
|---|---|
| Vérifier un lien | le champ d'analyse, un replié « Liens de test par niveau de risque » (quatre verdicts, puis un lien par dizaine de 0 à 100 %), le verdict, la carte « verdict à transmettre » |
| Analyser un lot | jusqu'à 100 adresses, extraction des liens d'un courriel collé, répartition des verdicts, tri du plus risqué au plus sain, filtre texte et par niveau, export CSV complet ou « critiques seulement » |

| Lecture | Ce qui est visible |
|---|---|
| Utilisateur (par défaut) | la phrase d'action (« Ne cliquez pas »), le domaine réel, trois raisons en clair, la conduite à tenir, les avertissements, les actions. Ni score, ni indice chiffré, ni vocabulaire interne |
| Analyste | tout ce qui précède, plus l'anneau du score et le seuil, l'avis chiffré des quatre modèles, les familles d'indices, et un replié technique qui donne les signatures MITRE et la réponse brute de l'API |

Le mode n'est pas conservé d'une session à l'autre : fermer l'onglet remet la
lecture utilisateur.

Navigation au clavier : Entrée lance l'analyse ; `Échap` sort du champ, puis `1`
et `2` changent d'écran, `m` bascule la lecture et `/` ramène au champ ; chaque segment d'adresse est atteignable par tabulation.
Sous 820 pixels de large, la navigation passe sur sa propre ligne, les blocs s'empilent
et les actions du verdict passent sur leur propre ligne.

Apparence : un thème sombre commute les fonds sans changer la couleur des
verdicts ; une feuille d'impression masque la navigation et les boutons ; si le
système demande de réduire les animations, le compteur du score ne s'anime pas.

Les métriques du modèle et le référentiel des 47 indices ne figurent pas en
façade : ce sont des informations de rapport. En lecture analyste, la réponse
brute de l'API les expose pour qui en a besoin.

Toute saisie passe par `normalize_url` côté serveur : une adresse sans schéma
reçoit `https://`, et une saisie qui n'est pas une adresse est refusée avec un
message en français (« pas une adresse : elle contient un espace ») au lieu de
recevoir un score. Dans le lot, les doublons et les saisies invalides sont
écartés et comptés dans le résumé.

## Les blocs d'une analyse

| Bloc | Donnée affichée |
|---|---|
| Verdict | la phrase d'action, le domaine réel, le nom du verdict ; en lecture analyste, l'anneau du score, le seuil 0,782 et l'écart en points |
| Pourquoi cette alerte | les trois signes qui ont le plus pesé, chacun avec une phrase en français |
| Où se cache le problème | l'adresse découpée, chaque segment coloré selon son risque, avec sa raison au clic |
| Où mène vraiment ce lien | adresse, nom d'hôte, domaine réel, marque imitée ; la ligne fautive est colorée |
| Avis des modèles | quatre modèles comparés, chacun avec son rôle en clair (lecture analyste) |
| Ce que le modèle a regardé | part de chaque famille d'indices dans la décision (lecture analyste) |
| Ce qu'il faut faire | trois ou quatre actions concrètes, par ordre d'urgence, et leur version analyste repliée |
| Lecture technique | replié : type d'attaque reconnu et poids des familles (lecture analyste) |
| Rien n'est caché | replié : la réponse complète du serveur, sans retouche (lecture analyste) |

## Ce qui a été ajouté après la revue de l'interface

| Élément | Où | Comportement |
|---|---|---|
| Jauge du seuil | carte du verdict | une barre graduée place le score par rapport au seuil 0,782 et une phrase dit de combien de points le lien le dépasse ou en reste éloigné |
| Copier | carte du verdict | copie un résumé de cinq lignes (verdict, domaine, risque, adresse, conduite à tenir) |
| Désarmer | carte du verdict | copie l'adresse neutralisée (`hxxps`, points entre crochets) : elle ne se clique plus dans un message transmis |
| Partager | carte du verdict | affiche un aperçu du verdict à transmettre, copie le résumé et propose le partage natif du système ; le lien produit (`/?url=…`) rouvre le même verdict |
| Verdict à transmettre | sous le verdict, dans la vue « Vérifier un lien » | aperçu lisible du score, du verdict, de l'adresse et de l'heure ; bouton pour retirer le cadre avant une capture d'écran |
| Exporter en CSV | panneau « Répartition » | un seul bouton, un vrai téléchargement (`clairlien-lot.csv`) ; la case « Seulement les cas critiques » restreint le fichier (`clairlien-lot-critiques.csv`). Aucune copie presse-papiers : un seul chemin, le fichier |
| Ce que ce score ne voit pas | retiré de l'interface | ces quatre limites restent dites à la section 5.7 du rapport |
| Version analyste des actions | dans « Ce qu'il faut faire » | replié visible uniquement en lecture analyste |
| Extraire les liens | vue « Analyser un lot » | colle un courriel ou un ticket et ne garde que les adresses ; les adresses neutralisées (`hxxps`, `[.]`) sont réarmées pour être analysées |
| Filtrer et trier le lot | tableau du lot | recherche texte, pastilles Tout / Critique / Probable / Zone grise / Légitime (couleurs distinctes : rouge, bleu, doré, vert), compteur « n sur N », lignes cliquables vers l'analyse détaillée |

L'aperçu « verdict à transmettre » n'est pas une image : c'est une carte HTML
que l'on capture ou que l'on recopie. Aucun rendu côté serveur n'est nécessaire.

## Historique en mémoire

Le lot analysé et le dernier verdict restent dans la mémoire de l'onglet
uniquement. Rien n'est écrit dans `localStorage` : fermer l'onglet efface tout,
ce qui tient la promesse de confidentialité affichée à l'écran.

## Ce que l'interface ne montre pas

Le radar comparatif et la carte géographique ont été retirés : le premier
comparait à des repères de littérature, la seconde imposait une résolution DNS
sortante. Le graphe de relations et la chronologie ont été remplacés par un bloc plus
lisible, la chaîne hôte → domaine → marque. Le « trajet de l'analyse en cinq
étapes » a ensuite été retiré : la vérification de pertinence a montré qu'il
répétait la latence déjà affichée. La courbe ROC et les poids des familles restent dans le
rapport, section 5.

## Langage

Les textes affichés s'adressent à un utilisateur non spécialiste : pas de
« TreeSHAP », de « log-odds » ni d'« IOC » à l'écran. Les libellés techniques sont
traduits (« Tirets dans le nom d'hôte », « Extension à risque », « Mots qui
poussent à se connecter ») et chaque contribution est une phrase, pas une valeur
seule. Les recommandations existent en deux versions dans l'API : `actions` pour
l'utilisateur, `actions_expert` pour un analyste.

## API

| Route | Méthode | Rôle |
|---|---|---|
| `/api/analyze` | POST | une adresse, analyse complète |
| `/api/batch` | POST | jusqu'à 100 adresses |
| `/api/presets` | GET | les douze cas de test conservés pour le rejeu |
| `/api/metrics` | GET | métriques, importance des indices, limites |
| `/api/sample-urls` | GET | échantillon réel du test aveugle |

```bash
curl -X POST http://localhost:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://www.paypa1-security.com/signin"}'
```

## Vie privée

Aucune adresse conservée : rien n'est écrit sur disque pendant une analyse, le
cache de réputation reste en mémoire du processus. L'outil n'ouvre jamais la page
inspectée. La seule requête sortante est la résolution DNS du référentiel de
réputation : elle ne transmet que le nom de domaine enregistré, désactivable par
`CLAIRLIEN_NETWORK_LOOKUP=0`.
