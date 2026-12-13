#!/usr/bin/env python3
"""Évalue la chaîne réellement servie (API, interface, terrain) sur tous les jeux.

C'est le seul chiffrage qui vaut : il passe par `src.serving`, exactement le
code que l'API appelle. Écrit `models/serving_evaluation.json` et met à jour la
section `serving_model` de `models/evaluation_metrics.json`.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import brier_score_loss, confusion_matrix, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.serving import predict, threshold  # noqa: E402

MODELS = ROOT / "models"


def stats(y, p, t):
    pred = (p >= t).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "threshold": t,
        "accuracy": float((tp + tn) / max(len(y), 1)),
        "precision": float(tp / max(tp + fp, 1)),
        "recall": float(tp / max(tp + fn, 1)),
        "f1_score": float(2 * tp / max(2 * tp + fp + fn, 1)),
        "roc_auc": float(roc_auc_score(y, p)) if len(set(y)) > 1 else None,
        "brier_score": float(brier_score_loss(y, p)),
        "false_positive_rate": float(fp / max(fp + tn, 1)),
        "false_negative_rate": float(fn / max(fn + tp, 1)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def main() -> None:
    t = threshold()
    out = {"threshold": t}

    for name in ("val", "external_test"):
        df = pd.read_csv(ROOT / "data" / "splits" / f"{name}.csv")
        p = predict(df.url.tolist())
        key = "validation" if name == "val" else "external_blind_test"
        out[key] = stats(df.label.values, p, t)
        m = out[key]
        print(f"{name:14s} F1 {m['f1_score']:.4f} P {m['precision']:.4f} R {m['recall']:.4f} "
              f"FPR {m['false_positive_rate']*100:.2f} % Brier {m['brier_score']:.4f}")

    # terrain : liens légitimes réels + liens piégés de contrôle
    terrain = {}
    for f in ("field_test.csv", "field_test_v2.csv", "field_test_phishing.csv"):
        df = pd.read_csv(ROOT / "data" / f)
        p = predict(df.url.tolist())
        legit, phish = df[df.label == 0], df[df.label == 1]
        terrain[f] = {
            "n_legit": int(len(legit)),
            "flagged": [{"url": u, "score_pct": round(float(s) * 100, 1)}
                        for u, s in zip(legit.url, p[df.label.values == 0]) if s >= t],
            "n_phish": int(len(phish)),
            "detected": int((p[df.label.values == 1] >= t).sum()),
        }
    tot_l = sum(v["n_legit"] for v in terrain.values())
    tot_f = sum(len(v["flagged"]) for v in terrain.values())
    tot_p = sum(v["n_phish"] for v in terrain.values())
    tot_d = sum(v["detected"] for v in terrain.values())
    out["field"] = {"sets": terrain, "legit": tot_l, "flagged": tot_f,
                    "false_alarm_rate": round(tot_f / max(tot_l, 1), 4),
                    "phish": tot_p, "detected": tot_d,
                    "recall": round(tot_d / max(tot_p, 1), 4)}
    print(f"terrain        {tot_f}/{tot_l} fausses alertes "
          f"({tot_f/max(tot_l,1)*100:.1f} %) · {tot_d}/{tot_p} pièges détectés")

    (MODELS / "serving_evaluation.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    # report dans evaluation_metrics.json (section servie)
    mp = MODELS / "evaluation_metrics.json"
    d = json.loads(mp.read_text())
    sm = d.get("serving_model", {})
    sm.update({"threshold_validation": t, "validation": out["validation"],
               "external_blind_test": out["external_blind_test"],
               "field_test": out["field"]})
    d["serving_model"] = sm
    mp.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")
    print("-> models/serving_evaluation.json et models/evaluation_metrics.json")


if __name__ == "__main__":
    main()
