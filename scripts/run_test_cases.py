"""Rejoue les douze cas de test sur l'API et affiche un tableau récapitulatif.

Le serveur doit tourner sur http://127.0.0.1:8000 :

    python3 -m uvicorn app.server:app --host 0.0.0.0 --port 8000
    python3 scripts/run_test_cases.py

Les adresses viennent de `docs/tests/cas_de_test.txt` ; les scores attendus sont ceux
consignés dans `docs/tests/cas_de_test.md`.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = "http://127.0.0.1:8000/api/analyze"


def analyze(url: str) -> dict:
    req = urllib.request.Request(
        API,
        data=json.dumps({"url": url}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def main() -> None:
    urls = [l.strip() for l in (ROOT / "docs" / "tests" / "cas_de_test.txt").read_text().splitlines() if l.strip()]
    seen, ordered = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            ordered.append(u)

    print(f"{'score':>6}  {'verdict':<22} adresse")
    print("-" * 96)
    for u in ordered:
        d = analyze(u)
        print(f"{d['risk_score_pct']:6.1f}  {d['verdict']:<22} {u}")

    print("-" * 96)
    print(f"{len(ordered)} liens analysés.")


if __name__ == "__main__":
    main()
