#!/usr/bin/env python3
"""Recalcule l'importance SHAP globale sur le modèle réellement servi (42 indices,
sans score NLP) et met à jour models/evaluation_metrics.json.

Nécessaire car l'ancien classement incluait le score NLP comme variable de l'arbre :
ce n'est plus l'architecture servie, donc l'afficher serait trompeur.
"""
import json, sys
from pathlib import Path

import joblib, numpy as np, pandas as pd, shap

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.feature_extractor import FEATURE_METADATA, FEATURE_NAMES, extract_url_features  # noqa: E402

DYN = ["domain_age_days", "dns_valid_records", "tls_cert_trust_score", "redirect_count",
       "has_cross_domain_redirect", "has_external_form_action", "external_resources_ratio",
       "dom_obfuscation_flags"]
meta = {m["name"]: m for m in FEATURE_METADATA}

bundle = joblib.load(ROOT / "models" / "serving_pipeline.joblib")
xgb = bundle["xgb"]
cols = list(xgb.get_booster().feature_names)

val = pd.read_csv(ROOT / "data" / "splits" / "val.csv").sample(n=3000, random_state=42)
rows = []
for _, r in val.iterrows():
    ctx = {c: (None if pd.isna(r[c]) else float(r[c])) for c in DYN}
    has = any(v is not None for v in ctx.values())
    f = extract_url_features(r["url"], dynamic_context=ctx if has else None)
    rows.append(f)
X = pd.DataFrame(rows, columns=FEATURE_NAMES)[cols]

sv = shap.TreeExplainer(xgb).shap_values(X)
mean_abs = np.abs(sv).mean(axis=0)
order = np.argsort(mean_abs)[::-1]
global_shap = [{"name": cols[i], "label_fr": meta[cols[i]]["label_fr"],
                "family": meta[cols[i]]["family"],
                "mean_abs_shap": round(float(mean_abs[i]), 5)} for i in order]

fam = {}
for i, c in enumerate(cols):
    fam[meta[c]["family"]] = fam.get(meta[c]["family"], 0.0) + float(mean_abs[i])
tot = sum(fam.values()) or 1.0
family_summary = [{"family": k, "share_pct": round(v / tot * 100, 1)}
                  for k, v in sorted(fam.items(), key=lambda kv: -kv[1])]

p = ROOT / "models" / "evaluation_metrics.json"
m = json.loads(p.read_text())
m["global_shap_importance"] = global_shap
m["family_shap_summary"] = family_summary
m["shap_provenance"] = ("calculé sur le modèle servi (XGBoost 42 indices bruts, sans score "
                        "NLP) sur 3000 URLs de validation")
p.write_text(json.dumps(m, indent=2, ensure_ascii=False))

print("Top 6 :")
for g in global_shap[:6]:
    print(f"  {g['label_fr']:<38} {g['mean_abs_shap']:.4f}  ({g['family']})")
print("Familles :", ", ".join(f"{f['family']} {f['share_pct']}%" for f in family_summary))
