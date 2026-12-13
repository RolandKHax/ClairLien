# Cas de test — ClairLien

Les douze liens de démonstration, retirés de l'interface et conservés ici pour
être rejoués à la main ou par script. Scores mesurés avec le modèle livré
(seuil 0,782) ; ils se reproduisent tant que les modèles de `models/` ne sont pas
réentraînés.

| Catégorie | Cas | Adresse | Score | Verdict |
|---|---|---|---|---|
| Lien piégé | Fausse page PayPal | `https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201` | 100.0 | PHISHING CRITIQUE |
| Lien piégé | Fausse page PayPal | `https://www.paypa1-security.com/signin` | 99.9 | PHISHING CRITIQUE |
| Lien piégé | Fausse page Apple | `https://www.xn--pple-43d.com/auth/signin` | 100.0 | PHISHING CRITIQUE |
| Lien piégé | Fausse banque marocaine via tunnel temporaire | `https://attijariwafa-secure-a8f921.ngrok-free.app/login/auth.html` | 100.0 | PHISHING CRITIQUE |
| Lien piégé | Adresse IP nue | `http://185.220.101.44:8080/microsoft/owa/auth/logon.aspx` | 100.0 | PHISHING CRITIQUE |
| Lien piégé | Site piraté qui héberge une fausse page Ameli | `https://www.boulangerie-portal.fr/wp-includes/js/tinymce/plugins/compat3x/ameli/login.php?user=assure@mail.fr` | 100.0 | PHISHING CRITIQUE |
| Lien piégé | Lien avec @ qui trompe l’œil | `https://login.microsoft.com@portal-session.top/auth/signin.php` | 100.0 | PHISHING CRITIQUE |
| Cas trompeur | Lien sobre mais domaine très récent + page piégée | `https://www.portail-interne.fr/connexion` | 62.5 | PHISHING PROBABLE |
| Lien sain | Vraie page PayPal | `https://www.paypal.com/signin?lang=fr` | 0.4 | LÉGITIME |
| Lien sain | Vraie page Attijariwafa Bank | `https://www.attijariwafabank.com/fr/espace-client` | 4.9 | LÉGITIME |
| Lien sain | Lien GitHub très long | `https://github.com/scikit-learn/scikit-learn/pull/1492/commits/8f92a1c4b7e2d3019a` | 0.0 | LÉGITIME |
| Lien sain | Site d’une petite entreprise locale | `https://www.clinique-moderne.ma/contact` | 3.5 | LÉGITIME |

## L'échelle de risque, un lien par dizaine

Le seuil de décision est à 0,782 ; les paliers ci-dessous montrent comment le
score se répartit. Tous ces scores sont ceux du modèle livré, mesurés par
`POST /api/analyze`.

| Palier | Adresse | Score mesuré | Verdict |
|---|---|---|---|
| 0 % | `https://docs.python.org/` | 0,0 | LÉGITIME |
| 10 % | `https://www.credit-agricole.fr/connexion` | 10,1 | LÉGITIME |
| 20 % | `https://www.societegenerale.fr` | 20,4 | LÉGITIME |
| 30 % | `https://www.cihbank.ma` | 34,3 | SUSPECT / ZONE GRISE |
| 40 % | `https://www.bmcebank.ma/login` | 44,1 | SUSPECT / ZONE GRISE |
| 50 % | `https://www.2m.ma/` | 55,9 | SUSPECT / ZONE GRISE |
| 60 % | `https://www.OCPgroup.ma/` | 68,8 | PHISHING PROBABLE |
| 70 % | `https://www.banquepopulaire.fr` | 70,1 | PHISHING PROBABLE |
| 80 % | `https://www.royalmansour.ma/connexion` | 85,0 | PHISHING PROBABLE |
| 90 % | `https://www.medi1.com` | 93,6 | PHISHING CRITIQUE |
| 100 % | `https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201` | 100,0 | PHISHING CRITIQUE |

Deux remarques à garder en tête si ces liens sont montrés en soutenance. D'abord,
plusieurs sont des sites **légitimes** que le modèle surévalue : `2m.ma`,
`medi1.com`, `royalmansour.ma`, `OCPgroup.ma`, `bmcebank.ma` et `cihbank.ma` ne
sont pas des sites piégés. Ils servent à occuper les paliers intermédiaires,
pas à illustrer un vrai danger ; le cas 100 % est le seul lien réellement piégé
de la liste. Ensuite, l'échelle est **irrégulière** entre 60 et 80 : le modèle
n'a pas produit d'adresse à 75 %, et le palier 80 % (85,0) doit se lire comme
« entre 80 et 90 ». Cette irrégularité est une observation, pas un défaut
corrigé.

Les quatre boutons de verdict, eux, utilisent des cas propres. Les scores
ci-dessous sont ceux du modèle livré, vérifiés par `POST /api/analyze` le
29 octobre 2026 ; un lien dont le score a bougé depuis un tour précédent est
signalé à part.

| Niveau | Adresse | Score | Ce que l'écran dit |
|---|---|---|---|
| Critique | `https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201` | 100,0 | Ne cliquez pas |
| Probable | `https://www.annuaire-artisans.ma/fiche/12345` | 76,4 | Probablement piégé |
| Zone grise | `https://www.cihbank.ma/mon-espace/login.php?session=1234` | 46,8 | Soyez prudent |
| Légitime | `https://www.impots.gouv.fr/accueil` | 0,2 | Aucun piège détecté |

## Le fichier brut, à copier dans le champ « Analyser un lot »

```
https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201
https://www.paypa1-security.com/signin
https://www.xn--pple-43d.com/auth/signin
https://attijariwafa-secure-a8f921.ngrok-free.app/login/auth.html
http://185.220.101.44:8080/microsoft/owa/auth/logon.aspx
https://www.boulangerie-portal.fr/wp-includes/js/tinymce/plugins/compat3x/ameli/login.php?user=assure@mail.fr
https://login.microsoft.com@portal-session.top/auth/signin.php
https://www.portail-interne.fr/connexion
https://www.paypal.com/signin?lang=fr
https://www.attijariwafabank.com/fr/espace-client
https://github.com/scikit-learn/scikit-learn/pull/1492/commits/8f92a1c4b7e2d3019a
https://www.clinique-moderne.ma/contact
```

## Rejouer

```bash
python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000   # dans un terminal
python3 scripts/run_test_cases.py                              # dans un autre
```

Le script lit `cas_de_test.txt`, interroge `/api/analyze` et affiche score,
verdict et latence pour chaque adresse.
