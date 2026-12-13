# Données — ClairLien

| Fichier | Contenu |
|---|---|
| `splits/train.csv` | 79 275 adresses d'apprentissage |
| `splits/val.csv` | 15 352 adresses de validation, domaines disjoints |
| `splits/external_test.csv` | 1 000 adresses du test aveugle (500 piégées, 500 légitimes) |
| `enriched_dataset_report.json` | rapport de construction : volumes par source, audit des distributions, contrôles de fuite |
| `tranco_top100k.txt` | 100 000 domaines les plus consultés, référentiel de réputation du service |
| `majestic_ranks.json` | 1 000 000 de domaines avec leur rang Majestic, fusionnés au référentiel |
| `real_legit_urls*.csv` | 87 030 URL réelles collectées sur 1 900 sites (sitemaps et accueil) |
| `field_test*.csv` | jeux de contrôle terrain : 115 liens légitimes, 15 liens piégés |
| `raw/phishing_db_sample.txt` | échantillon de liens actifs Phishing.Database (1,6 Mo) |
| `external/` | jeux extérieurs téléchargés (PhishTank, Tranco), hors dépôt : `python3 scripts/evaluate_external.py` les récupère |
| `geoip_cache.json` | cache de résolution DNS (domaine → IP), hérité de la version avec carte géographique ; plus utilisé par l'application livrée, conservé pour la traçabilité du corpus |

Reconstruire : `python3 scripts/collect_real_legit.py` puis
`python3 scripts/build_corpus_v4.py` (quelques minutes, les collectes et
l'échantillon de phishing étant déjà en cache).

Fichiers volontairement absents du dépôt (régénérables, plusieurs dizaines de Mo) :
`data/urls_dataset_enriched.csv` (assemblage des trois découpages) et
`data/cache_features/` (indices déjà extraits, supprimés avant chaque
réentraînement). `python3 scripts/build_corpus_v4.py` les recrée.
