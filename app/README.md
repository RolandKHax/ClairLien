# Application — ClairLien

| Fichier | Rôle |
|---|---|
| `server.py` | API FastAPI : `GET /` (interface), `POST /api/analyze`, `POST /api/batch`, `GET /api/presets`, `GET /api/metrics`, `GET /api/sample-urls` |
| `static/index.html` | Interface complète : deux écrans, une page de 68 Ko sans dépendance ni CDN |
| `static/assets/logo.svg` | Logo (bouclier et anneaux entrecroisés) |
| `static/assets/favicon.svg` | Icône d'onglet |
| `static/assets/features.json` | Référentiel des 47 indices, servi par `/api/metrics` et lu dans le rapport |

```bash
python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000
# http://127.0.0.1:8000
```

L'outil n'ouvre jamais la page inspectée. La résolution DNS du référentiel de réputation se désactive par `CLAIRLIEN_NETWORK_LOOKUP=0`.
