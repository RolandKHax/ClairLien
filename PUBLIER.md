# Publier ClairLien sur GitHub

Deux fichiers sont livrés, et ils se suffisent l'un à l'autre :

- **`ClairLien.bundle`** (32 Mo) : tout l'historique Git, branche `main`,
  cinq commits (état complet, documentation, deux révisions des supports,
  réglage du `.gitignore`).
- **`ClairLien-depot.tar.gz`** (33 Mo) : les mêmes fichiers sans `.git`, pour
  vérifier ou repartir de zéro si besoin.

Aucun jeton n'est nécessaire de mon côté : tu pousses depuis ta machine.

---

## Étape 0 : sauvegarder l'ancien dépôt

Le remplacement est définitif. Fais une copie miroir de l'état actuel :

```bash
git clone --mirror https://github.com/RolandKHax/ClairLien.git ClairLien-sauvegarde.git
```

## Étape 1 : récupérer et vérifier

Télécharge `ClairLien.bundle`, puis :

```bash
git clone ClairLien.bundle ClairLien
cd ClairLien
git log --oneline            # 5 lignes, tête 99d0098
git ls-files | wc -l         # 107
python3 -m pytest tests/ -q  # 30 passed
```

Si l'un de ces trois contrôles ne correspond pas, arrête-toi et dis-le-moi.

## Étape 2 : pousser

```bash
git remote add origin https://github.com/RolandKHax/ClairLien.git
git push --force origin main
```

Le `--force` est indispensable : l'historique local n'a **aucune racine commune**
avec celui du dépôt distant (5 commits contre 4, sans ancêtre commun).

## Étape 3 : vérifier en ligne

```bash
git ls-remote origin     # refs/heads/main doit pointer sur 99d0098
```

Puis dans le navigateur : 107 fichiers, cinq commits, le badge de la CI qui se
lance dans l'onglet Actions.

---

## Ce qui a été vérifié avant livraison

| Contrôle | Résultat |
|---|---|
| Clone neuf du bundle | 5 commits, 107 fichiers, 96 Mo hors `.git` |
| Tests sur ce clone | `30 passed in 10,46 s` |
| Audit d'interface | `OK : 65 / KO : 0` |
| PDF livrés | 21, 19 et 12 pages, `verifier_pdf.py` : 3 OK |
| Mesure terrain | 2 fausses alertes sur 115, 15 liens piégés sur 15 détectés |
| Fichiers de travail exclus | `uploads/`, `data/external/`, `archives/`, `data/geoip_cache.json` |
| Plus gros objet | `rf_phishing.joblib`, 26 Mo, sous la limite GitHub de 100 Mo |

---

## Nettoyage effectué

- `archives/index_v1_interface_precedente.html` supprimé : c'était une ancienne
  version de l'interface, sans usage.
- `app/static/assets/logo.svg` supprimé : doublon exact de `logo-wordmark.svg`,
  et aucun des deux n'est référencé par la page, qui dessine son logo en SVG
  inline. `logo-wordmark.svg` est conservé comme source du logotype.
- `data/geoip_cache.json` retiré du versionnement et ajouté au `.gitignore` :
  c'est un cache d'exécution qui contient les IP et pays des domaines analysés.
  Il se régénère tout seul.
- `uploads/` supprimé : captures de conversation, jamais versionnées.
- Caches Python, `.pytest_cache` et fichiers `.aux` retirés.

## Ce qui a été ajouté

- **`.github/workflows/verifications.yml`** : deux travaux, tests unitaires et
  audit d'interface, avec un délai maximal de 20 et 25 minutes.
- `outils/audit_interface.py` accepte désormais `CLAIRLIEN_AUDIT_URL`, pour que
  la CI choisisse son port, et annonce le bon nombre de contrôles (65).

---

## Deux points d'honnêteté

**L'historique Git est neuf.** Le dépôt local précédent a été perdu lors d'une
réinitialisation du dossier de travail, et je l'ai signalé en son temps. Ce
commit de base contient tout le travail, mais pas la chronologie des onze
versions intermédiaires. Si le jury doit voir cette progression, la sauvegarde de
l'étape 0 conserve l'ancien dépôt distant, qui a sa propre histoire.

**Deux chiffres de latence cohabitent, et c'est voulu.** Les 60 à 80 ms
correspondent à un cache chaud, mesuré le 11 décembre 2026 par appels directs au
moteur. Le premier appel d'un domaine inconnu monte jusqu'à 370 ms, le temps de
la résolution DNS ; c'est écrit dans le rapport, section performance.
