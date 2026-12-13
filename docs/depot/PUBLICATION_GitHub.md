# Mettre le dépôt sur GitHub

Le dépôt local est prêt. Il ne manque que trois décisions qui vous appartiennent
(nom, auteur, visibilité) et une commande.

## 1. Ce qui sera publié

110 fichiers versionnés, **97 Mo** de contenu, aucun fichier au-delà de 25 Mo : pas
besoin de Git LFS. L'historique pèse 54 Mo de plus, ce qui reste acceptable pour
un dépôt de projet.

| Contenu | Volume | Versionné |
|---|---|---|
| `data/` (corpus, découpages, référentiels) | 47 Mo | oui |
| `models/` (modèles sérialisés, métriques) | 46 Mo | oui |
| `docs/` (rapport, supports, figures, PDF) | 4,3 Mo | oui |
| code, tests, scripts, outils, interface | 1 Mo | oui |
| `.cache/`, `data/external/`, `archives/` | ~500 Mo | **non** (`.gitignore`) |

Les jeux extérieurs (PhishTank, Tranco) ne sont pas versionnés : ils se
retéléchargent avec `python3 scripts/evaluate_external.py`.

## 2. Identité du projet (renseignée)

L'identité est désormais inscrite dans les fichiers suivants ; il n'y a plus de
champ « à compléter » :

- `CITATION.cff` : `KPADENOU` / `Kossi Roland`, dépôt
  `https://github.com/RolandKHax/ClairLien`.
- `README.md`, section « Auteur » : nom, filière et encadrement.
- `docs/rapport/RAPPORT_ClairLien.tex` et
  `docs/presentation/PRESENTATION_ClairLien.tex` : pages de garde, recompilées.

Restent deux gestes qui dépendent de vous et ne peuvent pas être faits ici :

- `LICENSE` : le titulaire du droit d'auteur (actuellement « ClairLien — ENSA Béni
  Mellal »). Gardez MIT ou changez-la avant le premier envoi, pas après.
- `docs/depot/ATTESTATION.md` : la date et la signature, si le document part avec
  le dépôt.

## 3. Premier envoi

Le dépôt local porte déjà l'historique complet et un état propre : il n'y a plus
rien à committer, seulement à publier. L'auteur des envois est réglé
localement (`ClairLien <clairlien@example.invalid>`) ; remplacez-le par le vôtre
avant le premier `push` :

```bash
git config user.name "Votre Nom"
git config user.email "vous@exemple.com"
```

```bash
git log --oneline -3          # doit finir par « Audit de fond en comble… »
git status --short            # doit être vide
git branch -M main
git remote add origin git@github.com:<votre-compte>/ClairLien.git
git push -u origin main
```

## 4. Réglages conseillés sur GitHub

- **Description** : « Vérification d'URL expliquée en français — 47 indices,
  4 modèles, mesure interne et extérieure. »
- **Sujets** : `phishing`, `cybersecurity`, `explainable-ai`, `french`, `fastapi`.
- **Page d'accueil** : masquer `Docs`, montrer `README`.
- **Actions** : le fichier `.github/workflows/verifications.yml` lance les 30 tests
  puis l'audit des 65 contrôles d'interface à chaque envoi, en mode hors ligne
  (`CLAIRLIEN_NETWORK_LOOKUP=0`). Il s'active tout seul au premier `push`. La
  compilation des PDF n'y figure pas : elle demande une distribution LaTeX
  complète, que la CI ne télécharge pas. Les PDF livrés sont versionnés, et
  `outils/verifier_pdf.py` contrôle leur nombre de pages.
- **Sécurité** : activer « Private vulnerability reporting » pour que
  `SECURITY.md` ait une porte d'entrée.

## 5. Ce qu'il ne faut pas publier

- `archives/` (ancienne interface) : déjà exclu.
- Toute capture ou donnée contenant une adresse personnelle réelle.
- Un jeu extérieur téléchargé : il change tous les jours, il n'a pas sa place dans
  l'historique du dépôt.

## 6. Vérifier avant d'envoyer

```bash
git status --porcelain            # doit lister les fichiers voulus, rien de plus
git ls-files | wc -l              # 110
du -sh .git                       # l'historique reste raisonnable
python3 -m pytest tests/ -q       # 30 passés
python3 outils/audit_interface.py # 65 contrôles, 0 KO (serveur démarré)
```

Si `git ls-files` montre un fichier `.cache/` ou `data/external/`, le `.gitignore`
a été contourné : `git rm --cached <fichier>` avant de continuer.
