# Architecture

## Les quatre étages

```
Adresse → Extraction (47 indices + anatomie) → Modèles (arbre + texte)
        → Calibration (score 0-100, seuil) → Explication + API
```

Chaque étage s'exécute et se teste séparément. L'extraction prend environ 30 ms
pour 47 indices ; l'inférence et l'attribution complètent la centaine de
millisecondes.

## Deux modes

| Mode | Indices | Quand |
|---|---|---|
| Lien seul | 35 | usage courant : on reçoit une adresse, on ne dispose de rien d'autre |
| Inspection complète | 43 | un analyseur fournit le contexte réseau et le comportement du document |

Les huit indices de site (âge du domaine, DNS, certificat, redirections,
formulaire externe, ressources, obfuscation) valent « inconnu » en mode lien
seul. L'arbre traite nativement ces valeurs manquantes.

## Les cinq familles d'indices

| Famille | Nombre | Exemples |
|---|---|---|
| Lexicale et statistique | 14 | longueur, entropie de Shannon, densité de chiffres |
| Structurelle et syntaxique | 11 | profondeur de sous-domaines, sous-domaine d'un domaine établi, tirets, port |
| Anti-évasion et marques | 10 | distance d'édition, Punycode, décalage d'autorité, extension à risque, tunnel |
| Domaine, DNS et TLS | 6 | rang de réputation (Tranco + Majestic), âge, validité DNS, certificat |
| Comportement et DOM | 5 | redirections, formulaire externe, obfuscation |

## Deux indices décisifs

`tranco_rank` donne la réputation sous forme de **rang continu**, fusion de Tranco
(100 000 domaines) et de Majestic (1 000 000). La Banque Al-Maghrib passe ainsi
de « inconnu » à « peu classé », ce qui n'est pas la même chose.

`subdomain_of_known_domain` et `brand_left_of_domain` séparent deux situations
que la forme seule confond : `classroom.google.com` (sous-domaine d'un domaine
établi, banal) et `paypal.com.secure-xyz.tld` (marque à gauche d'un domaine
inconnu, usurpation d'autorité).

## Choix techniques

| Élément | Choix | Raison |
|---|---|---|
| Classifieur | XGBoost | valeurs manquantes natives, sortie exploitable par SHAP |
| Texte | TF-IDF caractères 3–5 + régression logistique | motifs morphologiques sans tokenisation |
| Calibration | régression logistique sur deux scores | corrige la surconfiance de l'arbre |
| Interface | HTML, CSS, JavaScript natif | une page de 64 Ko, aucune dépendance |
| API | FastAPI | typage, documentation, asynchrone |
