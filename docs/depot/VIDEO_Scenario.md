# Scénario de la vidéo de démonstration — 2 min 30

Livrable (3). Capture d'écran commentée, sans visage obligatoire, voix claire en
français. Format MP4, moins de 100 Mo.

Les adresses utilisées sont dans `docs/tests/cas_de_test.txt` (copier-coller), les
scores attendus dans `docs/tests/cas_de_test.md`.

## Avant d'enregistrer

```bash
python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000
# http://127.0.0.1:8000 en plein écran, sur l'accueil
```

Vérifier que le serveur est démarré et que la pastille « API connectée » est
verte en haut à droite.

## Déroulé

**0:00 – 0:15 · Présentation**
« Bonjour. Je présente ClairLien, un outil qui vérifie un lien et explique
pourquoi il est dangereux. ENSA Béni Mellal, filière IA et cybersécurité. »

**0:15 – 0:50 · Un lien piégé évident**
Coller `https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201`.
Montrer le score 100, le verdict critique, la phrase de conduite à tenir. Descendre
sur le découpage et s'arrêter là : « le vrai domaine, c'est
`secure-verify-account.xyz`, pas paypal ».

**0:50 – 1:20 · Un cas plus fin**
Coller `https://www.paypa1-security.com/signin`. Montrer le score 99,9 et la
signature « typosquatting ». Expliquer : « à l'œil, c'est le même mot ; le modèle
compare chaque segment aux marques connues, y compris après substitution de
chiffres. » Enchaîner sur `https://www.portail-interne.fr/connexion` et son
verdict « phishing probable » : l'outil sait aussi douter.

**1:20 – 1:45 · Un lien sain, long et complexe**
Coller le lien GitHub de `docs/tests/cas_de_test.txt`. Montrer le score 0 et le domaine
officiel reconnu. Message : « une adresse longue n'est pas un piège en soi ; le
modèle ne se fie pas à la longueur ».

**1:45 – 2:10 · Analyse par lot**
Ouvrir « Analyser un lot », coller les douze adresses de `docs/tests/cas_de_test.txt`,
puis « Analyser le lot ». Montrer la répartition, la latence et l'export CSV. Le
fichier se termine sans qu'aucune adresse ait été écrite sur disque.

**2:10 – 2:30 · Transparence et conclusion**
Revenir sur un verdict, ouvrir « Lecture technique » et montrer le seuil 0,782 et
la latence réelle. Terminer : « sur mille liens jamais vus, 0,9940 de F1 et aucune
fausse alerte ; sur le terrain, 1,7 % de fausses alertes. Les limites sont dans le
rapport, pas cachées. »

## À éviter

- Ne pas lire un texte mot pour mot : garder les chiffres, improviser les
  transitions.
- Ne pas montrer le code pendant la vidéo, sauf si le jury l'a demandé.
- Ne pas évoquer d'autre produit par son nom.
