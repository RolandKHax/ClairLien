#!/usr/bin/env python3
"""
scripts/train_enriched.py — Entraînement ClairLien v3 sur corpus enrichi.

Principes d'honnêteté méthodologique appliqués ici :
  * le seuil de décision est choisi sur la VALIDATION uniquement, jamais sur le test ;
  * le test externe aveugle (1000 URLs, hostnames jamais vus) n'est utilisé qu'UNE fois,
    à la fin, pour mesurer la performance réelle hors distribution ;
  * les colonnes dynamiques (DNS/TLS/DOM) sont NaN pour toutes les URLs réelles :
    le modèle ne peut pas s'appuyer sur un artefact de collecte ;
  * deux modèles distincts sont entraînés (complet 43 indices / statique 35 indices)
    pour mesurer ce que le contexte apporte réellement ;
  * le modèle servi à l'API est le modèle brut (pas de CalibratedClassifierCV) afin
    que TreeSHAP reste exact — la calibration est mesurée (Brier), pas revendiquée.

Sorties : models/*.joblib + models/evaluation_metrics.json + models/training_report.md
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, brier_score_loss, confusion_matrix,
                             f1_score, precision_recall_curve, precision_score,
                             recall_score, roc_auc_score, roc_curve)
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.feature_extractor import (FEATURE_METADATA, FEATURE_NAMES,  # noqa: E402
                                   extract_url_features)
from src.xai_explainer import _extract_morph_text  # noqa: E402

DATA = ROOT / "data"
SPLITS = DATA / "splits"
MODELS = ROOT / "models"
MODELS.mkdir(exist_ok=True)
SEED = 42

DYN_COLS = ["domain_age_days", "dns_valid_records", "tls_cert_trust_score",
            "redirect_count", "has_cross_domain_redirect", "has_external_form_action",
            "external_resources_ratio", "dom_obfuscation_flags"]
STATIC_FEATURES = [f for f in FEATURE_NAMES if f not in DYN_COLS]
FAMILY_OF = {m["name"]: m["family"] for m in FEATURE_METADATA}
LABEL_OF = {m["name"]: m["label_fr"] for m in FEATURE_METADATA}

KEY_FULL = "XGBoost (Hybride Complet : URL + NLP + Domaine/DOM)"
KEY_STATIC = "XGBoost (Mode Statique Rapide : URL + NLP seuls)"
KEY_NLP = "Branche NLP seule (TF-IDF Char N-Grams)"


def log(msg: str) -> None:
    print(f"[train] {msg}", flush=True)


# ---------------------------------------------------------------------------
# 1. NLP : TF-IDF char 3-5 + régression logistique
# ---------------------------------------------------------------------------
def fit_nlp(train: pd.DataFrame) -> Pipeline:
    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                  max_features=120_000, min_df=2,
                                  sublinear_tf=True, lowercase=True)),
        ("clf", LogisticRegression(C=4.0, max_iter=2000, solver="liblinear")),
    ])
    pipe.fit(train["morph"], train["label"])
    return pipe


# ---------------------------------------------------------------------------
# 2. Matrices de caractéristiques
# ---------------------------------------------------------------------------
FEAT_CACHE = DATA / "cache_features"
FEAT_CACHE.mkdir(exist_ok=True)


def build_features(df: pd.DataFrame, nlp_scores: np.ndarray, cache_key: str | None = None) -> pd.DataFrame:
    """Extrait les indices ; le résultat est mis en cache sur disque (20 min gagnées)."""
    if cache_key:
        path = FEAT_CACHE / f"{cache_key}.csv.gz"
        if path.exists():
            cached = pd.read_csv(path)
            if len(cached) == len(df):
                log(f"  indices en cache : {path.name}")
                return cached[FEATURE_NAMES]
    rows = []
    for (_, r), p in zip(df.iterrows(), nlp_scores):
        ctx = {c: (None if pd.isna(r[c]) else float(r[c])) for c in DYN_COLS}
        has_ctx = any(v is not None for v in ctx.values())
        feats = extract_url_features(r["url"], dynamic_context=ctx if has_ctx else None,
                                     nlp_score=float(p))
        rows.append(feats)
    out = pd.DataFrame(rows, columns=FEATURE_NAMES)
    if cache_key:
        out.to_csv(FEAT_CACHE / f"{cache_key}.csv.gz", index=False, compression="gzip")
    return out


# ---------------------------------------------------------------------------
# 3. Métriques
# ---------------------------------------------------------------------------
def evaluate(y_true: np.ndarray, proba: np.ndarray, threshold: float) -> dict:
    pred = (proba >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    fpr_curve, tpr_curve, _ = roc_curve(y_true, proba)
    prec_c, rec_c, _ = precision_recall_curve(y_true, proba)
    keep = np.linspace(0, len(fpr_curve) - 1, min(200, len(fpr_curve))).astype(int)
    keep_p = np.linspace(0, len(prec_c) - 1, min(200, len(prec_c))).astype(int)
    return {
        "threshold": round(float(threshold), 4),
        "accuracy": float(accuracy_score(y_true, pred)),
        "precision": float(precision_score(y_true, pred, zero_division=0)),
        "recall": float(recall_score(y_true, pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, proba)),
        "pr_auc": float(np.trapezoid(rec_c[::-1], prec_c[::-1])),
        "brier_score": float(brier_score_loss(y_true, proba)),
        "false_positive_rate": float(fp / max(fp + tn, 1)),
        "false_negative_rate": float(fn / max(fn + tp, 1)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "roc_curve": {"fpr": [round(float(x), 5) for x in fpr_curve[keep]],
                      "tpr": [round(float(x), 5) for x in tpr_curve[keep]]},
    }


def pick_threshold(y_val: np.ndarray, proba_val: np.ndarray,
                   max_fpr: float = 0.01) -> float:
    """Seuil choisi sur la VALIDATION : F1 max sous contrainte FPR <= max_fpr."""
    best_t, best_f1 = 0.5, -1.0
    for t in np.linspace(0.05, 0.95, 91):
        pred = (proba_val >= t).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_val, pred, labels=[0, 1]).ravel()
        fpr = fp / max(fp + tn, 1)
        f1 = f1_score(y_val, pred, zero_division=0)
        if fpr <= max_fpr and f1 > best_f1:
            best_t, best_f1 = float(t), f1
    return best_t, best_f1


# ---------------------------------------------------------------------------
# 4. Programme principal
# ---------------------------------------------------------------------------
def main() -> None:
    t_start = time.time()
    train = pd.read_csv(SPLITS / "train.csv")
    val = pd.read_csv(SPLITS / "val.csv")
    ext = pd.read_csv(SPLITS / "external_test.csv")
    log(f"Chargé : train {len(train):,} / val {len(val):,} / test externe {len(ext):,}")

    for d in (train, val, ext):
        d["morph"] = d["url"].map(_extract_morph_text)

    # --- jeu terrain : les liens qu'une personne colle vraiment -------------
    field = None
    fpath = DATA / "field_test.csv"
    if fpath.exists():
        field = pd.read_csv(fpath)
        field = field[~field.url.isin(set(train.url) | set(val.url) | set(ext.url))].reset_index(drop=True)
        # colonnes de contexte absentes du fichier terrain : on les crée vides,
        # comme pour toute URL analysée en mode « lien seul »
        for c in DYN_COLS:
            field[c] = float("nan")
        field["morph"] = field["url"].map(_extract_morph_text)
        log(f"jeu terrain chargé : {len(field):,} URL")


    # --- NLP ---------------------------------------------------------------
    log("Branche NLP (TF-IDF char 3-5 + LR) …")
    nlp = fit_nlp(train)
    nlp_tr = nlp.predict_proba(train["morph"])[:, 1]
    nlp_va = nlp.predict_proba(val["morph"])[:, 1]
    nlp_ex = nlp.predict_proba(ext["morph"])[:, 1]
    log("Branche NLP entraînée.")

    # --- caractéristiques --------------------------------------------------
    log("Extraction des 43 indices (train) …")
    X_tr = build_features(train, nlp_tr, "train")
    log("Extraction (val) …")
    X_va = build_features(val, nlp_va, "val")
    log("Extraction (test externe) …")
    X_ex = build_features(ext, nlp_ex, "ext")
    if field is not None and len(field):
        nlp_fi = nlp.predict_proba(field["morph"])[:, 1]
        X_fi = build_features(field, nlp_fi)

    y_tr, y_va, y_ex = train["label"].values, val["label"].values, ext["label"].values

    # médianes d'entraînement (utiles au Random Forest, insensible aux NaN)
    medians = X_tr.median(numeric_only=True).fillna(0.0).to_dict()
    fill = lambda X: X.fillna(medians)  # noqa: E731

    results: dict[str, dict] = {}
    models: dict[str, object] = {}

    # --- XGBoost complet ---------------------------------------------------
    log("XGBoost complet (43 indices) …")
    xgb = XGBClassifier(
        n_estimators=900, max_depth=7, learning_rate=0.055,
        subsample=0.9, colsample_bytree=0.85, min_child_weight=3,
        reg_lambda=1.5, reg_alpha=0.2, gamma=0.05,
        tree_method="hist", eval_metric="logloss",
        early_stopping_rounds=60, n_jobs=2, random_state=SEED)
    xgb.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], verbose=False)
    log(f"  arbres retenus : {xgb.best_iteration + 1}")
    p_va = xgb.predict_proba(X_va)[:, 1]
    t_full, f1_full = pick_threshold(y_va, p_va)
    log(f"  seuil validation : {t_full:.2f} (F1 val {f1_full:.4f})")
    results[KEY_FULL] = evaluate(y_va, p_va, t_full)
    ex_full = evaluate(y_ex, xgb.predict_proba(X_ex)[:, 1], t_full)
    models["xgboost_phishing.joblib"] = xgb

    # --- XGBoost statique (35 indices) -------------------------------------
    log("XGBoost statique (35 indices, sans contexte) …")
    xgb_s = XGBClassifier(
        n_estimators=800, max_depth=7, learning_rate=0.06,
        subsample=0.9, colsample_bytree=0.9, min_child_weight=3,
        reg_lambda=1.5, reg_alpha=0.2, tree_method="hist",
        eval_metric="logloss", early_stopping_rounds=60,
        n_jobs=2, random_state=SEED)
    xgb_s.fit(X_tr[STATIC_FEATURES], y_tr,
              eval_set=[(X_va[STATIC_FEATURES], y_va)], verbose=False)
    p_s = xgb_s.predict_proba(X_va[STATIC_FEATURES])[:, 1]
    t_static, f1_static = pick_threshold(y_va, p_s)
    log(f"  seuil validation : {t_static:.2f} (F1 val {f1_static:.4f})")
    results[KEY_STATIC] = evaluate(y_va, p_s, t_static)
    ex_static = evaluate(y_ex, xgb_s.predict_proba(X_ex[STATIC_FEATURES])[:, 1], t_static)

    # --- LightGBM ----------------------------------------------------------
    log("LightGBM complet …")
    lgbm = LGBMClassifier(n_estimators=900, num_leaves=63, learning_rate=0.055,
                          subsample=0.9, colsample_bytree=0.85, reg_lambda=1.5,
                          min_child_samples=10, n_jobs=2, random_state=SEED,
                          verbose=-1)
    lgbm.fit(X_tr, y_tr, eval_set=[(X_va, y_va)], eval_metric="binary_logloss",
             callbacks=[])
    results["LightGBM (Hybride Complet : URL + NLP + Domaine/DOM)"] = \
        evaluate(y_va, lgbm.predict_proba(X_va)[:, 1], t_full)
    models["lightgbm_phishing.joblib"] = lgbm

    # --- Random Forest -----------------------------------------------------
    log("Random Forest complet (peut prendre plusieurs minutes) …")
    rf = RandomForestClassifier(n_estimators=300, max_depth=28, min_samples_leaf=1,
                                n_jobs=2, random_state=SEED, class_weight="balanced")
    rf.fit(fill(X_tr)[FEATURE_NAMES], y_tr)
    results["Random Forest (Hybride Complet : URL + NLP + Domaine/DOM)"] = \
        evaluate(y_va, rf.predict_proba(fill(X_va)[FEATURE_NAMES])[:, 1], t_full)
    models["rf_phishing.joblib"] = rf

    # --- jeu terrain (taux de fausses alertes sur liens réels) --------------
    field_eval = None
    if field is not None and len(field):
        p_fi = xgb.predict_proba(X_fi)[:, 1]
        pred_fi = (p_fi >= t_full).astype(int)
        flagged = [{"url": u, "score_pct": round(float(p) * 100, 1)}
                   for u, p, y in zip(field.url, p_fi, pred_fi) if y == 1]
        flagged.sort(key=lambda r: -r["score_pct"])
        field_eval = {
            "n": int(len(field)),
            "false_alarm_rate": round(len(flagged) / len(field), 4),
            "false_alarms": flagged[:40],
            "median_score_pct": round(float(np.median(p_fi) * 100), 1),
            "p95_score_pct": round(float(np.percentile(p_fi, 95) * 100), 1),
            "note": ("liens légitimes d'usage courant (courriel, cours, documentation, "
                     "banque, administration), jamais vus à l'entraînement ni dans la collecte"),
        }
        log(f"jeu terrain : {len(flagged)}/{len(field)} fausses alertes "
            f"({100*len(flagged)/len(field):.1f} %), score médian "
            f"{field_eval['median_score_pct']:.1f}")

    # --- NLP seul ----------------------------------------------------------
    results[KEY_NLP] = evaluate(y_va, nlp_va, 0.5)
    ex_nlp = evaluate(y_ex, nlp_ex, 0.5)
    models["char_ngram_pipeline.joblib"] = nlp

    # --- SHAP global (modèle servi) ---------------------------------------
    log("Classement SHAP global …")
    sample = X_tr.sample(n=min(3000, len(X_tr)), random_state=SEED)
    explainer = shap.TreeExplainer(xgb)
    sv = explainer.shap_values(sample)
    mean_abs = np.abs(sv).mean(axis=0)
    order = np.argsort(mean_abs)[::-1]
    global_shap = [{"name": FEATURE_NAMES[i], "label_fr": LABEL_OF[FEATURE_NAMES[i]],
                    "family": FAMILY_OF[FEATURE_NAMES[i]],
                    "mean_abs_shap": round(float(mean_abs[i]), 5)} for i in order]

    fam_abs: dict[str, float] = {}
    for i, f in enumerate(FEATURE_NAMES):
        fam_abs[FAMILY_OF[f]] = fam_abs.get(FAMILY_OF[f], 0.0) + float(mean_abs[i])
    total_abs = sum(fam_abs.values()) or 1.0
    family_summary = [{"family": k, "share_pct": round(v / total_abs * 100, 1)}
                      for k, v in sorted(fam_abs.items(), key=lambda kv: -kv[1])]

    # --- ventilation par catégorie (validation) ---------------------------
    val = val.copy()
    val["proba"] = p_va
    val["pred_full"] = (val["proba"] >= t_full).astype(int)
    val["proba_static"] = p_s
    val["pred_static"] = (val["proba_static"] >= t_static).astype(int)
    cat_rows = []
    for (lab, cat), g in val.groupby(["label", "category"]):
        acc_full = accuracy_score(g["label"], g["pred_full"])
        cat_rows.append({
            "type": "Phishing" if lab == 1 else "Légitime",
            "category": str(cat), "count": int(len(g)),
            "accuracy_full": round(float(acc_full), 4),
            "accuracy_static": round(float(accuracy_score(g["label"], g["pred_static"])), 4),
            "mean_risk_score_full": round(float(g["proba"].mean() * 100), 1),
        })
    cat_rows.sort(key=lambda r: (r["type"], -r["count"]))

    # --- assemblage du rapport --------------------------------------------
    heap_size = 0
    for name in models:
        heap_size += int((MODELS / name).stat().st_size) if (MODELS / name).exists() else 0

    dataset_summary = {
        "total_urls": int(len(train) + len(val)),
        "train_urls": int(len(train)),
        "test_urls": int(len(val)),
        "external_test_urls": int(len(ext)),
        "num_features": len(FEATURE_NAMES),
        "static_features": len(STATIC_FEATURES),
        "dynamic_features": len(DYN_COLS),
        "enriched": True,
        "version": "3.0-hostname-grouped",
        "split_strategy": "groupé par hostname (aucun domaine partagé train/val)",
        "unique_hostnames": int(pd.concat([train, val])["hostname"].nunique()),
        "labels": {"legitimate": int((train.label == 0).sum() + (val.label == 0).sum()),
                   "phishing": int((train.label == 1).sum() + (val.label == 1).sum())},
        "by_source": pd.concat([train, val])["source"].value_counts().to_dict(),
        "real_urls_share_pct": round(float((
            (train.source != "synthetic_v1") & (train.source != "generated_typosquat")).mean() * 100), 1),
    }

    payload = {
        "dataset_summary": dataset_summary,
        "benchmarks": results,
        "external_blind_test": {
            "n": int(len(ext)),
            "note": ("1000 URLs dont 500 phishing réels Phishing.Database et 500 légitimes "
                     "Tranco, hostnames jamais vus à l'entraînement, aucune URL ni aucun "
                     "domaine partagé avec le train/validation"),
            "complet": ex_full,
            "statique": ex_static,
            "nlp_seul": ex_nlp,
        },
        "field_test": field_eval,
        "global_shap_importance": global_shap,
        "family_shap_summary": family_summary,
        "category_breakdown": cat_rows,
        "train_medians": {k: float(v) for k, v in medians.items()},
        "thresholds": {"hybride_complet": t_full, "statique": t_static,
                       "selection": "max F1 sous contrainte FPR <= 1% sur la validation"},
        "training_config": {
            "xgboost": "900 arbres max, profondeur 7, lr 0.055, early stopping 60 "
                       f"-> {xgb.best_iteration + 1} arbres retenus",
            "calibration": "aucune (modèle brut conservé pour que TreeSHAP reste exact)",
            "seed": SEED, "hostname_grouped_split": True,
        },
        "limitations": [
            "Les colonnes dynamiques (âge du domaine, DNS, TLS, DOM) ne sont pas renseignées "
            "dans ce corpus : le mode complet n'apporte aucun gain démontré.",
            "Une partie des liens piégés est fabriquée (sous-domaine de marque, typosquat, "
            "IP nue, tunnel) : elle sert la couverture, pas la mesure de généralisation.",
            "Pas de validation temporelle (train J-30 / test J-0) : la dérive n'est pas mesurée.",
            "Le test externe fait 1000 URLs d'un seul lot Phishing.Database du jour.",
            "Les liens légitimes proviennent des sitemaps de 1 200 domaines : les sites sans "
            "sitemap, les pages derrière authentification et les intranets sont absents.",
        ],
    }
    (MODELS / "evaluation_metrics.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    for name, obj in models.items():
        joblib.dump(obj, MODELS / name)
    heap_size = sum((MODELS / n).stat().st_size for n in models)

    # --- console + rapport lisible ----------------------------------------
    log("=" * 68)
    log("VALIDATION (hostnames disjoints du train)")
    for k, m in results.items():
        log(f"  {k:<58} F1 {m['f1_score']:.4f}  P {m['precision']:.4f}  "
            f"R {m['recall']:.4f}  FPR {m['false_positive_rate']:.4f}")
    log("-" * 68)
    log("TEST EXTERNE AVEUGLE (1000 URLs jamais vues)")
    for k, m in (("complet", ex_full), ("statique", ex_static), ("nlp_seul", ex_nlp)):
        log(f"  {k:<58} F1 {m['f1_score']:.4f}  P {m['precision']:.4f}  "
            f"R {m['recall']:.4f}  FPR {m['false_positive_rate']:.4f}  "
            f"AUC {m['roc_auc']:.4f}  Brier {m['brier_score']:.4f}")
    log("-" * 68)
    log(f"Modèles sauvés : {heap_size/1e6:.1f} Mo | durée {time.time()-t_start:.0f}s")
    log("=" * 68)

    lines = ["# Rapport d'entraînement ClairLien v3", "",
             f"Corpus : {dataset_summary['total_urls']:,} URLs, "
             f"{dataset_summary['unique_hostnames']:,} hostnames distincts "
             f"({dataset_summary['labels']['legitimate']:,} légit / "
             f"{dataset_summary['labels']['phishing']:,} phishing).", "",
             "## Validation (hostnames disjoints)", "",
             "| Modèle | F1 | Précision | Rappel | FPR | AUC | Seuil |",
             "|---|---|---|---|---|---|---|"]
    for k, m in results.items():
        lines.append(f"| {k} | {m['f1_score']:.4f} | {m['precision']:.4f} | "
                     f"{m['recall']:.4f} | {m['false_positive_rate']:.4f} | "
                     f"{m['roc_auc']:.4f} | {m['threshold']:.2f} |")
    lines += ["", "## Test externe aveugle (1000 URLs, 985 hostnames jamais vus)", "",
              "| Modèle | F1 | Précision | Rappel | FPR | AUC | Brier |",
              "|---|---|---|---|---|---|---|"]
    for k, m in (("Complet (43)", ex_full), ("Statique (35)", ex_static),
                 ("NLP seul", ex_nlp)):
        lines.append(f"| {k} | {m['f1_score']:.4f} | {m['precision']:.4f} | "
                     f"{m['recall']:.4f} | {m['false_positive_rate']:.4f} | "
                     f"{m['roc_auc']:.4f} | {m['brier_score']:.4f} |")
    if field_eval:
        lines += ["", "## Jeu terrain (liens légitimes d'usage courant, jamais vus)", "",
                  f"{len(field_eval['false_alarms'])} fausses alertes sur {field_eval['n']} liens "
                  f"({field_eval['false_alarm_rate']*100:.1f} %), score médian "
                  f"{field_eval['median_score_pct']:.1f}/100.", ""]
    lines += ["", "## Limites assumées", ""] + [f"- {x}" for x in payload["limitations"]]
    (MODELS / "training_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    log("Rapport écrit : models/training_report.md")


if __name__ == "__main__":
    main()
