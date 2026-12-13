#!/usr/bin/env python3
"""Évalue le modèle servi sur des liens légitimes réels, hors corpus.

Ces liens ne sont ni dans l'entraînement ni dans la collecte : ils forment le
seul contrôle qui mesure ce qui compte en usage réel — le taux de fausses
alertes sur des adresses que l'on colle vraiment.

    python3 scripts/evaluate_field.py                 # tous les jeux trouvés
    python3 scripts/evaluate_field.py data/field_test.csv

Écrit models/field_evaluation.json et affiche un résumé.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.serving import predict, threshold  # noqa: E402

MODELS = ROOT / "models"
DYN_COLS = ["domain_age_days", "dns_valid_records", "tls_cert_trust_score",
            "redirect_count", "has_cross_domain_redirect", "has_external_form_action",
            "external_resources_ratio", "dom_obfuscation_flags"]


def score_all(urls: list[str]) -> np.ndarray:
    """Score du modèle servi — exactement la chaîne de l'API (garde-fou compris)."""
    return predict(urls)


def evaluate(path: Path) -> dict:
    """Sépare les liens légitimes (fausses alertes) des liens piégés (rappel).

    Un même fichier peut porter les deux étiquettes : `label` vaut 1 pour un
    lien piégé. Le taux de fausses alertes ne se calcule que sur les légitimes.
    """
    df = pd.read_csv(path)
    p = score_all(df.url.tolist())
    seuil = threshold()
    df = df.assign(score=p)

    legit = df[df.label == 0]
    phish = df[df.label == 1]
    flagged = [{"url": r.url, "score_pct": round(float(r.score) * 100, 1)}
               for r in legit[legit.score >= seuil].itertuples()]
    flagged.sort(key=lambda r: -r["score_pct"])
    missed = [{"url": r.url, "score_pct": round(float(r.score) * 100, 1)}
              for r in phish[phish.score < seuil].itertuples()]
    return {
        "file": path.name,
        "n": int(len(df)),
        "n_legit": int(len(legit)),
        "n_phish": int(len(phish)),
        "flagged": len(flagged),
        "false_alarm_rate": round(len(flagged) / len(legit), 4) if len(legit) else None,
        "detected": int(len(phish) - len(missed)),
        "recall": round((len(phish) - len(missed)) / len(phish), 4) if len(phish) else None,
        "median_score_pct": round(float(np.median(p) * 100), 1),
        "p95_score_pct": round(float(np.percentile(p, 95) * 100), 1),
        "details": flagged,
        "missed": missed,
    }


def main() -> None:
    given = [Path(a) for a in sys.argv[1:]]
    if given:
        paths = given
    else:
        paths = [f for f in sorted((ROOT / "data").glob("field_test*.csv")) if f.is_file()]
    paths = [f for f in paths if f.is_file()]
    if not paths:
        sys.exit("Aucun fichier de test trouvé (data/field_test*.csv).")

    results = []
    for path in paths:
        r = evaluate(path)
        results.append(r)
        print(f"\n{path.name} — {r['n']} liens "
              f"({r['n_legit']} légitimes, {r['n_phish']} piégés)")
        if r["n_legit"]:
            print(f"  fausses alertes : {r['flagged']}/{r['n_legit']} "
                  f"({r['false_alarm_rate']*100:.1f} %)  score médian {r['median_score_pct']}")
            for d in r["details"]:
                print(f"     {d['score_pct']:6.1f}  {d['url'][:74]}")
        if r["n_phish"]:
            print(f"  détectés : {r['detected']}/{r['n_phish']} ({r['recall']*100:.1f} %)")
            for m in r["missed"]:
                print(f"     raté {m['score_pct']:5.1f}  {m['url'][:70]}")

    total_n = sum(r["n_legit"] for r in results)
    total_f = sum(r["flagged"] for r in results)
    total_p = sum(r["n_phish"] for r in results)
    total_d = sum(r["detected"] for r in results)
    seuil = 0.026 if False else None
    summary = {
        "sets": results,
        "total_legit": total_n,
        "total_flagged": total_f,
        "total_false_alarm_rate": round(total_f / total_n, 4) if total_n else None,
        "total_phish": total_p,
        "total_detected": total_d,
        "total_recall": round(total_d / total_p, 4) if total_p else None,
    }
    (MODELS / "field_evaluation.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nTOTAL : {total_f}/{total_n} fausses alertes "
          f"({(total_f/total_n*100) if total_n else 0:.1f} %) · "
          f"{total_d}/{total_p} liens piégés détectés")
    print("-> models/field_evaluation.json")


if __name__ == "__main__":
    main()
