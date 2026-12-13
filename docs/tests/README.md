# Cas de test

Les douze liens de démonstration, retirés de l'interface et conservés ici.

| Fichier | Rôle |
|---|---|
| `cas_de_test.txt` | les douze adresses, une par ligne, à copier dans le champ « Analyser un lot » |
| `cas_de_test.md` | le tableau des cas, avec les scores et verdicts attendus |

```bash
python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000   # terminal 1
python3 scripts/run_test_cases.py                              # terminal 2
```

Résultat du dernier rejeu (modèle livré, seuil 0,782) : sept critiques,
un probable, quatre légitimes, douze verdicts conformes.
