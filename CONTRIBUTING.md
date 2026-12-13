# Contribuer à ClairLien

Merci de lire ceci avant d'ouvrir une demande de fusion : le projet a des règles
qui ne se devinent pas.

## Mettre en place

```bash
git clone <url-du-depot> && cd ClairLien
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python3 -m playwright install chromium      # captures et audit d'interface
python3 -m uvicorn app.server:app --port 8000
```

Le corpus et les modèles sont versionnés : rien à télécharger ni à entraîner pour
démarrer. Sur une machine sans les bibliothèques système de Chromium, l'audit
d'interface peut demander `LD_LIBRARY_PATH` — c'est un détail d'environnement, pas
une dépendance du projet.

## Avant chaque demande de fusion

```bash
python3 -m pytest tests/ -q                  # 30 tests
python3 outils/audit_interface.py            # 65 contrôles (serveur démarré)
```

Les deux doivent passer. Un test cassé n'est jamais « à réparer plus tard » : il
signale qu'un chiffre du rapport ne se rejoue plus.

## Règles du projet

- **Français** partout : interface, documentation, messages d'erreur, noms de
  variables lisibles dans le code de service. Les identifiants techniques des
  indices restent en anglais, ce sont des clés de données.
- **Aucun chiffre qui ne sorte d'un script.** Tout nombre affiché dans le rapport,
  la présentation ou l'interface doit être reproductible par une commande du
  dépôt. Un chiffre sans commande est un chiffre inventé.
- **Aucun jargon en lecture utilisateur.** La lecture analyste existe pour ça.
- **Aucun `localStorage`, aucun cookie.** Rien n'est conservé d'une visite à
  l'autre, et c'est vérifié par l'audit.
- **Aucune page inspectée n'est téléchargée.** L'outil lit l'adresse, pas le site.
  Toute proposition qui casse cette promesse doit être discutée avant d'être codée.
- **Palette imposée** : doré, blanc, noir, vert, bleu, rouge, violet. « Probable »
  en bleu, « Zone grise » en doré, jamais l'inverse.
- **Pas de trait d'union cadratin dans les libellés d'interface.**
- **Guillemets français en `\og{}` … `\fg{}` dans les sources LaTeX.** Écrire
  « … » directement produit parfois `ń … ż` dans le PDF : la police EC n'a pas le
  glyphe et se rabat sur un caractère polonais. `make typo` le détecte.

## Ce que le projet accepte volontiers

- Une **validation temporelle** : découper le corpus par date de collecte et
  mesurer la dérive. C'est le manque le plus sérieux.
- Un **test adversarial** : des URL construites pour tromper le modèle.
- Le **remplacement des 12 853 négatifs générés** par des URL réelles.
- L'**alimentation des huit indices inertes** (DNS, TLS, DOM), avec la mesure du
  gain — ou la preuve qu'il n'y en a pas.
- Des **marques marocaines** dans `src/brand_inventory.py`, avec leur site
  officiel et une source vérifiable.

## Ce que le projet refuse

- Un chiffre amélioré par un réglage de seuil présenté comme un progrès.
- Une fonctionnalité qui stocke l'adresse analysée, même « temporairement ».
- Un nouvel indice sans mesure de son apport réel.
- Une capture d'écran qui ne correspond pas au code livré.

## Structure d'une contribution

`main` reste toujours vert. Une branche par sujet (`validation-temporelle`,
`indices-dns`…), une demande de fusion qui dit **ce qui change, comment c'est
mesuré, et ce que ça casse**. Si un chiffre du rapport change, joignez la commande
et la sortie.
