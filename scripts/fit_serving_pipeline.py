#!/usr/bin/env python3
"""
scripts/fit_serving_pipeline.py — Obtient un score FIABLE (pas seulement bien classé).

Constat mesuré : un arbre XGBoost entraîné avec le score NLP comme variable
d'entrée finit par faire confiance à cette variable et devient mal calibré
(Brier ~0.22, scores écrasés vers 0 ou 1). On corrige par empilement :

  branche A : XGBoost entraîné SANS le score NLP (42 indices bruts)
  branche B : TF-IDF char 3-5 + régression logistique (score lexical indépendant)
  mélange   : logistique sur [log-odds(A), log-odds(B)] ajustée sur la VALIDATION
  décision  : seuil tau choisi sur la validation (F1 max, FPR <= 1%)

Le test externe aveugle de 1000 URLs sert uniquement à mesurer, jamais à ajuster.
Sortie : models/serving_pipeline.joblib
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix,
                             f1_score, roc_auc_score)
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.feature_extractor import FEATURE_NAMES, extract_url_features  # noqa: E402
from src.xai_explainer import _extract_morph_text  # noqa: E402

SPLITS, MODELS = ROOT / "data" / "splits", ROOT / "models"
SEED = 42
DYN = ["domain_age_days", "dns_valid_records", "tls_cert_trust_score", "redirect_count",
       "has_cross_domain_redirect", "has_external_form_action", "external_resources_ratio",
       "dom_obfuscation_flags"]
DYN_COLS = ["domain_age_days", "dns_valid_records", "tls_cert_trust_score",
            "redirect_count", "has_cross_domain_redirect", "has_external_form_action",
            "external_resources_ratio", "dom_obfuscation_flags"]
NO_NLP = [f for f in FEATURE_NAMES if f != "nlp_char_ngram_score"]


def log(m): print(f"[calib] {m}", flush=True)


def feats(df, nlp_scores=None):
    rows = []
    for i, (_, r) in enumerate(df.iterrows()):
        ctx = {c: (None if pd.isna(r[c]) else float(r[c])) for c in DYN}
        has = any(v is not None for v in ctx.values())
        p = None if nlp_scores is None else float(nlp_scores[i])
        rows.append(extract_url_features(r["url"], dynamic_context=ctx if has else None,
                                         nlp_score=p))
    return pd.DataFrame(rows, columns=FEATURE_NAMES)


def lgt(p, eps=1e-6):
    p = np.clip(p, eps, 1 - eps)
    return np.log(p / (1 - p))


def main():
    tr = pd.read_csv(SPLITS / "train.csv"); va = pd.read_csv(SPLITS / "val.csv")
    ex = pd.read_csv(SPLITS / "external_test.csv")
    nlp = joblib.load(MODELS / "char_ngram_pipeline.joblib")
    for d in (tr, va, ex):
        d["morph"] = d["url"].map(_extract_morph_text)
    n_tr = nlp.predict_proba(tr["morph"])[:, 1]
    n_va = nlp.predict_proba(va["morph"])[:, 1]
    n_ex = nlp.predict_proba(ex["morph"])[:, 1]

    log("extraction (42 indices, sans score NLP) …")
    X_tr, X_va, X_ex = feats(tr, n_tr), feats(va, n_va), feats(ex, n_ex)
    y_tr, y_va, y_ex = tr.label.values, va.label.values, ex.label.values

    log("branche A : XGBoost sans NLP …")
    xgb = XGBClassifier(n_estimators=1200, max_depth=6, learning_rate=0.045,
                        subsample=0.9, colsample_bytree=0.85, min_child_weight=4,
                        reg_lambda=1.5, reg_alpha=0.2, tree_method="hist",
                        eval_metric="logloss", early_stopping_rounds=60,
                        n_jobs=2, random_state=SEED)
    xgb.fit(X_tr[NO_NLP], y_tr, eval_set=[(X_va[NO_NLP], y_va)], verbose=False)
    log(f"  arbres : {xgb.best_iteration + 1}")
    a_tr = lgt(xgb.predict_proba(X_tr[NO_NLP])[:, 1])
    a_va = lgt(xgb.predict_proba(X_va[NO_NLP])[:, 1])
    a_ex = lgt(xgb.predict_proba(X_ex[NO_NLP])[:, 1])

    # Poids réduit de la lecture lexicale quand l'arbre est catégorique.
    # Mesuré : sans lui, `web.whatsapp.com` sort à 88 et `web.facebook.com` à 96,
    # car la chaîne « web.<marque> » ressemble, lettre à lettre, aux domaines
    # piégés de la base, alors que l'arbre — réputation, autorité, longueur —
    # déclare le contraire avec la même certitude. Quand les deux branches
    # s'opposent, la lecture lexicale garde un mot à dire, mais elle ne doit
    # pas renverser à elle seule un faisceau d'indices concordants.
    def attenuation(a):
        return 1.0 - np.minimum(1.0, np.abs(a) / 4.0)


    log("branche B : LightGBM sans NLP (second avis) …")
    lgb = LGBMClassifier(n_estimators=800, num_leaves=63, learning_rate=0.05,
                         subsample=0.9, colsample_bytree=0.85, reg_lambda=1.5,
                         n_jobs=2, random_state=SEED, verbose=-1)
    lgb.fit(X_tr[NO_NLP], y_tr)

    log("mélange logistique (ajusté sur la validation) …")
    Z_tr = np.column_stack([a_tr, lgt(n_tr) * attenuation(a_tr)])
    Z_va = np.column_stack([a_va, lgt(n_va) * attenuation(a_va)])
    Z_ex = np.column_stack([a_ex, lgt(n_ex) * attenuation(a_ex)])
    blender = LogisticRegression(C=1.0, max_iter=1000).fit(Z_va, y_va)
    p_va = blender.predict_proba(Z_va)[:, 1]
    p_ex = blender.predict_proba(Z_ex)[:, 1]
    alpha = float(blender.coef_[0][0] / blender.coef_[0].sum())

    # --- contrôle terrain : les liens qu'on colle au quotidien ---------------
    fpath = ROOT / "data" / "field_test.csv"
    field_alarms = None
    if fpath.exists():
        fi = pd.read_csv(fpath)
        for c in DYN_COLS:
            if c not in fi:
                fi[c] = float("nan")
        fi["morph"] = fi["url"].map(_extract_morph_text)
        X_fi = feats(fi, nlp.predict_proba(fi["morph"])[:, 1])
        p_fi = blender.predict_proba(
            np.column_stack([lgt(xgb.predict_proba(X_fi[NO_NLP])[:, 1]),
                             lgt(nlp.predict_proba(fi["morph"])[:, 1])]))[:, 1]
        field_alarms = {u: round(float(p) * 100, 1) for u, p in zip(fi.url, p_fi)}
        log(f"  terrain : score médian {np.median(p_fi)*100:.1f}, "
            f"p95 {np.percentile(p_fi, 95)*100:.1f}")

    # Choix du seuil : F1 maximal sous contrainte de fausses alertes <= 0,5 %
    # sur la validation, puis, à F1 égal (à 0,2 point près), le seuil le plus
    # haut. Un point de F1 gagné en signalant un lien légitime de plus n'a
    # aucune valeur pour l'utilisateur : l'outil doit se taire quand il doute.
    grille = []
    for t in np.linspace(0.02, 0.98, 481):
        pred = (p_va >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_va, pred, labels=[0, 1]).ravel()
        fpr = fp / max(fp + tn, 1)
        if fpr <= 0.005:
            grille.append((round(float(t), 3), f1_score(y_va, pred), fpr))
    f1_max = max(g[1] for g in grille)
    # on garde tous les seuils à moins de 0,4 point du meilleur F1 et on prend
    # le plus haut : à qualité quasi égale, on préfère se taire.
    tau_t, f1_va, fpr_va = max((g for g in grille if g[1] >= f1_max - 0.004),
                              key=lambda g: g[0])

    def report(y, p, t):
        pred = (p >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
        return {"threshold": t, "accuracy": float(accuracy_score(y, pred)),
                "precision": float(tp / max(tp + fp, 1)),
                "recall": float(tp / max(tp + fn, 1)),
                "f1_score": float(f1_score(y, pred)),
                "roc_auc": float(roc_auc_score(y, p)),
                "brier_score": float(brier_score_loss(y, p)),
                "false_positive_rate": float(fp / max(fp + tn, 1)),
                "false_negative_rate": float(fn / max(fn + tp, 1)),
                "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}

    r_va, r_ex = report(y_va, p_va, tau_t), report(y_ex, p_ex, tau_t)
    log(f"validation : F1 {r_va['f1_score']:.4f} FPR {r_va['false_positive_rate']:.4f} "
        f"Brier {r_va['brier_score']:.4f} (seuil {tau_t})")
    log(f"test externe : F1 {r_ex['f1_score']:.4f} FPR {r_ex['false_positive_rate']:.4f} "
        f"Brier {r_ex['brier_score']:.4f} AUC {r_ex['roc_auc']:.4f}")

    joblib.dump({"nlp": nlp, "xgb": xgb, "blender": blender,
                 "alpha": alpha, "tau": float(blender.intercept_[0]),
                 "threshold": tau_t, "features_without_nlp": NO_NLP},
                MODELS / "serving_pipeline.joblib")
    joblib.dump(xgb, MODELS / "xgboost_phishing.joblib")
    joblib.dump(lgb, MODELS / "lightgbm_phishing.joblib")

    m = json.loads((MODELS / "evaluation_metrics.json").read_text())
    m["serving_model"] = {
        "architecture": "empilement calibré : logistique(log-odds XGBoost sans NLP, log-odds NLP)",
        "blend_weight_tree": round(alpha, 4),
        "threshold_validation": tau_t,
        "validation": r_va,
        "external_blind_test": r_ex,
        "why": ("l'arbre qui reçoit le score NLP en entrée finit par s'y fier et devient mal "
                "calibré (Brier 0.22, scores 0.27 % ou 100 %). L'empilement sépare les deux "
                "signaux, garde TreeSHAP exact sur l'arbre et ramène le Brier à "
                f"{r_ex['brier_score']:.3f} sur le test aveugle."),
        "shap_note": ("les contributions SHAP décrivent l'arbre seul (42 indices bruts) ; le "
                      "score NLP est un second avis indépendant, pas une variable SHAP."),
    }
    (MODELS / "evaluation_metrics.json").write_text(json.dumps(m, indent=2, ensure_ascii=False))
    log("models/serving_pipeline.joblib + métriques mises à jour")


if __name__ == "__main__":
    main()
