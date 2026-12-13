# Où en est ClairLien, honnêtement

Document de travail, à ne pas remettre au jury. Il chiffre ce qui marche, ce qui
ne marche pas encore, et ce que la mesure extérieure a changé.

## Note globale : 85 % du travail demandé

| Volet | Avant ce tour | Maintenant | Ce qui a bougé |
|---|---|---|---|
| Outil et démonstrateur | 88 % | 91 % | garde-fous « marque usurpée » et « page hébergée », export unique, audit de fond en comble (sept défauts corrigés), 30 tests, 65 contrôles d'interface |
| Validation scientifique | 68 % | 76 % | mesure extérieure réelle (PhishTank, Tranco), lecture par année, écart de fuite mesuré |
| **Global** | **80 %** | **85 %** | |

Les 15 points manquants ne sont pas du polish : ce sont des travaux de fond, listés
plus bas, qui ne se règlent pas en une soirée.

## Les cinq reproches, un par un

| # | Reproche | État | Ce qu'il reste à faire |
|---|---|---|---|
| 1 | Corpus fabriqué par le projet | **traité pour l'essentiel** | 12 853 négatifs sur 79 275 restent générés ; les remplacer par des URL réelles demande une nouvelle collecte |
| 2 | Aucune validation externe | **traité** | 2 000 liens PhishTank + 2 000 domaines Tranco mesurés ; OpenPhish et URLhaus restent à brancher |
| 3 | Aucune validation temporelle ni adversariale | **partiellement traité** | rappels par année (2023-2026) publiés ; la coupure temporelle stricte demanderait des dates sur tout le corpus ; le test adversarial reste à faire |
| 4 | Huit indices inertes | **traité, chiffré** | importance apprise = 0,000000 pour les huit ; dit dans le rapport et dans la soutenance |
| 5 | Terrain minuscule (115 adresses) | **remplacé** | PhishTank et Tranco prennent le relais ; l'audit terrain reste une anecdote, présentée comme telle |

## Ce que la mesure extérieure a révélé

- Rappel réel sur PhishTank : **50,6 %** (tirages A et B : 50,6 et 51,5).
  Le chiffre du rapport (98,8 %) est donc surestimé d'un facteur deux.
- **41 %** des liens PhishTank vivent sur une plateforme grand public : l'URL seule
  n'y contient aucun signal. C'est une limite de méthode, pas un bug.
- Fausses alertes : **0,8 %** sur les 10 000 sites les plus consultés du monde,
  **3,3 %** sur la longue traîne (domaines générés automatiquement).
- AUC externe **0,857** : le modèle sépare, mais le seuil servi privilégie la
  prudence contre les fausses alertes.
- Écart de fuite mesuré : 97,6 % de rappel sur des liens jamais vus contre 99,5 %
  sur des liens vus à l'entraînement.

## Pourquoi 99,5 % ne s'obtient pas en trichant

Atteindre 99,5 % sur les données extérieures demanderait de détecter ce que l'URL
ne contient pas : le contenu de la page. Trois voies existent, aucune n'est un
réglage.

1. **Lire les pages** (DOM, formulaire, redirections). Cela demanderait de
   télécharger les liens — ce que le projet s'interdit aujourd'hui — et de
   réentraîner les huit indices inertes. C'est le seul vrai levier, de l'ordre de
   plusieurs semaines.
2. **Brancher un flux de renseignement** (PhishTank, OpenPhish, URLhaus) pour
   reconnaître les campagnes déjà signalées. Gain immédiat sur le rappel, à
   condition d'accepter une dépendance externe et une latence de mise à jour.
3. **Baisser le seuil** pour rattraper des détections : le rappel monte de 50,6 à
   65,4 % au seuil 0,30 en échange de 6,2 % de fausses alertes. C'est un arbitrage,
   pas un progrès, et il dégrade le produit.

Annoncer 99,5 % sans l'une de ces trois voies serait un mensonge mesurable en une
commande.

## Les explications : ce qui ne tenait pas, et ce qui a été fait

Relecture des deux lectures, cas par cas, avant de considérer la soutenance prête.

| Défaut constaté | Gravité | État |
|---|---|---|
| Une page `.php` décrite comme « un fichier qui peut exécuter du code » | Une raison d'alerte fausse, repérable en trois secondes par un analyste | **corrigé** : la phrase parle d'une page serveur banale, et désigne la conjonction avec un mot-clé |
| Trois raisons qui disent trois fois « le domaine est connu » | L'utilisateur n'apprend rien sur un lien sain | **corrigé** : les raisons sont choisies dans toutes les contributions, la troisième doit changer de famille |
| « Point de vigilance » affiché sous un verdict LÉGITIME | Contradiction visible entre la phrase et le verdict | **corrigé** : le sens de la phrase dépend du verdict, pas seulement du signe SHAP |
| `benchmarks` de l'API : 96 % de détection, 4 % de fausses alertes, « explainabilité 20/100 » | Chiffres inventés, contraires au rapport | **corrigé** : les repères viennent maintenant de `serving_evaluation.json` et `external_evaluation.json` |
| Zone grise annoncée « signaux contradictoires » sans dire lesquels | Le cas où l'explication sert le plus | **corrigé** : le signe qui retient est ajouté, marqué, dans la même liste |
| La conclusion « d'où la zone grise » s'affichait aussi sur un verdict **probable** | Phrase codée en dur : contredisait le verdict | **corrigé** : elle dépend du niveau définitif |
| « Probable » et « Zone grise » avaient la même classe interne (`warn`) | L'écran ne distinguait pas deux verdicts différents | **corrigé** : quatre classes, bleu pour probable, doré pour zone grise |
| Le bloc « ce qui pousse / ce qui retient » répétait la liste au-dessus | Redondance signalée en relecture | **corrigé** : une seule liste, le contre-point ajouté et marqué |

## L'audit de fond en comble : dix défauts de plus

Passe systématique sur toute l'application : douze cas de test rejoués, onze
paliers de l'échelle vérifiés, sept adresses examinées phrase par phrase, lot de
cent adresses, cent une adresses, quinze entrées hostiles, latence mesurée.

| Défaut constaté | Gravité | État |
|---|---|---|
| Les longueurs commentées par le signe du modèle : « 36 caractères, soit un point de vigilance » sous un verdict Légitime, « 10 caractères, soit un point de vigilance » sous un verdict d'alerte | La même mesure recevait un jugement contraire au verdict affiché juste à côté | **corrigé** : lecture factuelle par rapport à une valeur de référence mesurée sur 4 000 URL légitimes du corpus |
| `cihbank.ma`, domaine officiel de la banque, accusé d'usurpation de marque (verdict forcé à « probable ») | Faux positif sur une adresse légitime, causé par un garde-fou | **corrigé** : le domaine officiel de chaque marque inventoriée est exclu du contrôle |
| La page d'accueil de Google affichée en « zone grise » à 0,0 point | Verdict contredisant le score affiché, sur l'adresse la plus banale qui soit | **corrigé** : une plateforme ne compte que si le contenu est publié sur un sous-domaine (docs., drive., blogspot.) ou un raccourcisseur |
| « Le domaine figure parmi les 1 sites les plus consultés au monde » pour Google | Un rang présenté comme un compte | **corrigé** : « figure au 1er rang des domaines les plus consultés » |
| « Chemin de 0 caractère, ce qui reste court » dans « ce qui pousse vers l'alerte » | Une phrase rassurante sous un titre d'alerte | **corrigé** : les deux listes sont filtrées par le côté factuel de la valeur, exposé par l'API (`evidence_side`) |
| Coller plus de 100 adresses affichait `List should have at most 100 items` | Message technique en anglais, en pleine démonstration | **corrigé** : limite annoncée en français, bouton pour ne garder que les cent premières, et filtre des messages techniques dans l'appel réseau |
| Le cache GeoIP écrivait un fichier à chaque analyse, alors que la page et le rapport promettent « rien n'est écrit sur disque » | Une promesse de confidentialité fausse, contredite par `data/geoip_cache.json` grossi de 100 entrées pendant un simple test de lot | **corrigé** : le cache reste en mémoire, la persistance demande une variable d'environnement réservée aux scripts d'évaluation ; les trois textes qui décrivent la confidentialité disent maintenant exactement ce qui se passe |
| Sur `cihbank.ma` (42,5 points), les raisons affichées étaient « chemin court », « nom d'hôte court », « moins profond que d'ordinaire » : trois mesures rassurantes sous le titre « ce qui pèse » | Une liste qui se remplit de son contraire, faute de mieux | **corrigé** : aucun repli sur les mesures incohérentes ; liste vide et explication nommée (le doute vient de la réputation, pas de l'écriture) |
| « appartient aux classements mondiaux de réputation (Tranco, Majestic) » pour `cihbank.ma`, 547 416e au monde | Un rang présenté comme une réputation, et « inconnu » affiché pour un domaine classé loin | **corrigé** : la phrase donne le rang réel, et l'accueil dit « peu ou pas classé » au lieu de « inconnu » |
| Un test attendait 60,0 là où le modèle livré donne 58,5, et devenait instable quand sept moteurs se chargeaient en mémoire | Une suite de tests qui ne prouve plus rien | **corrigé** : valeur remesurée par l'API, moteur unique partagé, 30 tests en 11 s |

Six tests et onze contrôles d'interface verrouillent ces points (30 tests, 65
contrôles au total). Le dernier défaut, lui, se vérifie à la main : après une analyse,
`git status` doit rester propre.

## Ce qui a été corrigé dans ce tour

- Export CSV : un seul bouton « Exporter en CSV », un vrai fichier, plus aucune
  copie presse-papiers.
- Deux garde-fous ajoutés au service : marque usurpée dans un sous-domaine ou
  après l'arobe (rattrape `login.microsoft.com@portal-session.top`), et page
  hébergée sur une plateforme grand public (annoncée « à vérifier », plus jamais
  « légitime »).
- Mesure extérieure reproductible, rapport de 21 pages avec une section 5.8, une
  réserve nouvelle dans le résumé et une sous-section « les défauts trouvés et
  corrigés à l'audit ».

## La phrase à dire en soutenance

« Sur son propre corpus, l'outil atteint 99 % ; sur les liens réels de PhishTank,
il en détecte un sur deux et en met deux sur cinq en « à vérifier ». Nous
préférons publier les deux chiffres : le premier dit que la chaîne fonctionne, le
second dit ce qui reste à construire. »
