# Méthode et résultats

## Corpus

| Source | Adresses | Étiquette |
|---|---|---|
| Sitemaps et accueil de 1 900 sites | 40 823 | légitime, URL réelles |
| **Phishing.Database (liens actifs)** | **22 753** | **piégé, observé réellement** |
| Sites inconnus des classements (réels) | 13 557 | légitime, URL réelles |
| Domaines autonomes inconnus | 8 332 | légitime, construits |
| Longue traîne (sites locaux) | 5 687 | légitime, construit |
| Chemins de compromission | 5 594 | légitime, négatifs durs |
| Formes des grands services | 1 312 | légitime, construit |
| Sites officiels de marques | 260 | légitime, construit |
| **Total** | **94 627** | 71 874 / 22 753 |

Découpage **par nom de domaine** : 79 275 apprentissage, 15 352 validation,
1 000 test aveugle. Zéro recouvrement, vérifié par assertion.

## Le modèle servi

Deux signaux séparés, puis recalibrés :

1. **XGBoost** sur 45 indices bruts (sans le score lexical) ;
2. **TF-IDF caractères 3–5 + régression logistique** sur le texte de l'adresse ;
3. **régression logistique de mélange**, ajustée sur la validation ;
4. seuil de décision **0,535**, choisi pour maximiser le F1 sous 1 % de fausses
   alertes.

Séparer les deux signaux corrige la surconfiance de l'arbre : l'erreur de Brier
passe de 0,020 à 0,008 et les fausses alertes de 3,0 % à 1,40 %. L'attribution
SHAP reste exacte, puisque l'arbre n'a jamais vu le score lexical.

## Résultats

| Jeu | F1 | Précision | Rappel | Fausses alertes | Brier |
|---|---|---|---|---|---|
| Validation (15 352) | 0,9782 | 0,9950 | 0,9620 | 0,20 % | 0,0091 |
| **Test aveugle (1 000)** | **0,9940** | 1,0000 | 0,9880 | **0,00 %** | 0,0037 |
| Contrôle terrain (115 légitimes) | — | — | — | **1,7 %** | — |

Test aveugle : 500 vrais négatifs, aucune fausse alerte, 6 ratés, 494 vrais positifs.
Seuil de décision : 0,782, choisi pour que les fausses alertes restent sous 0,5 %
sur la validation (et non pour maximiser le F1).

## Ce que les erreurs ont appris

La version précédente affichait 0,9900 de F1 et signalait pourtant **44 %** des
liens légitimes d'usage courant. Quatre causes, quatre remèdes :

| Défaut | Conséquence | Remède |
|---|---|---|
| Aucun sous-domaine légitime dans le corpus | `classroom.google.com` jugé dangereux | 54 213 URL réelles collectées |
| Réputation binaire (dans le top ou inconnu) | tout site peu classé suspecté | rang continu Tranco + Majestic (1 M de domaines) |
| Usurpation mal définie | marque à gauche d'un domaine établi prise pour un piège | indice de décalage d'autorité |
| Longue traîne absente | sites locaux tous suspects | négatifs durs dédiés |

| Domaine inconnu minoritaire dans sa strate | 76 % des adresses sans rang étaient piégées : tout site peu classé recevait 85–99 | 23 234 exemples de sites inconnus, dont la moitié en page d'accueil |
| Collecte presque sans `http` (0,8 % contre 24 % côté phishing) | le protocole devenait un indice | 3 288 URL piégées réelles en `http`, 35 % d'accueil `http` côté légitime |

Résultat : **1,7 %** de fausses alertes sur 115 liens réels (2 liens), détection intacte.

## Limites

- 33 196 liens légitimes sur 71 874 sont **construits** (longue traîne, chemins
  de compromission, formes des grands services, sites de marques).
- Sites sans sitemap, pages authentifiées et intranets **absents** de la collecte.
- Test aveugle issu d'**un seul lot** : ±0,6 point de F1 à 95 %.
- **Aucune validation temporelle**, aucun test adversarial.
- Les 8 indices « site » ne sont pas alimentés : le mode complet n'apporte aucun
  gain démontré.
- Liste de 45 marques : angle mort sur les enseignes locales.
