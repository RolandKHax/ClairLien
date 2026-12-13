"""Évaluation sur des données qui ne viennent pas du projet.

Deux jeux indépendants, choisis parce qu'ils sont publics et datés :

  * PhishTank — liens piégés vérifiés par des humains, avec leur date de
    soumission (permet une lecture temporelle) ;
  * Tranco — domaines les plus consultés au monde ; une URL tirée parmi les
    100 000 premiers est un négatif dont personne n'a choisi la forme. Deux
    tranches sont mesurées séparément : le haut du classement (top 10 000) et
    la longue traîne (10 000 à 100 000), parce qu'un domaine de traîne a souvent
    une forme que le modèle n'a jamais vue.

Le rapport est écrit dans `models/external_evaluation.json`. Les fichiers
téléchargés restent dans `data/external/` et ne sont pas versionnés.

    python3 scripts/evaluate_external.py --n 1000
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE))
CACHE = RACINE / "data" / "external"
SORTIE = RACINE / "models" / "external_evaluation.json"
AGENTS = {"User-Agent": "ClairLien-evaluation/1.0 (projet etudiant)"}


def telecharger(url: str, nom: str) -> Path:
    CACHE.mkdir(parents=True, exist_ok=True)
    cible = CACHE / nom
    if cible.exists():
        return cible
    req = urllib.request.Request(url, headers=AGENTS)
    with urllib.request.urlopen(req, timeout=60) as r:
        cible.write_bytes(r.read())
    return cible


def jeu_phishtank(n: int, seed: int) -> pd.DataFrame:
    f = telecharger("https://data.phishtank.com/data/online-valid.csv", "phishtank.csv")
    df = pd.read_csv(f)
    df = df[df.verified == "yes"].drop_duplicates("url")
    df["date"] = pd.to_datetime(df.submission_time, utc=True, errors="coerce")
    return df.dropna(subset=["date"]).sample(min(n, len(df)), random_state=seed).reset_index(drop=True)


def jeu_tranco(seed: int) -> pd.DataFrame:
    cible = CACHE / "tranco_top1m.csv"
    if not cible.exists():
        import zipfile

        info = json.loads(telecharger(
            "https://tranco-list.eu/api/lists/date/latest", "tranco_latest.json").read_text())
        brut = telecharger(info["download"], "tranco_download").read_bytes()
        if brut[:2] == b"PK":  # parfois une archive, parfois le CSV brut
            with zipfile.ZipFile(CACHE / "tranco_download") as z:
                brut = z.read([x for x in z.namelist() if x.endswith(".csv")][0])
        cible.write_bytes(brut)
    df = pd.read_csv(cible, header=None, names=["rang", "domaine"])
    return df.assign(url="https://" + df.domaine.astype(str) + "/")


def tableau(nom: str, urls: list[str], positif: bool) -> dict:
    """Mesure le service tel qu'il rend son verdict, pas seulement son score.

    Quatre catégories, dans l'ordre où l'utilisateur les reçoit :
      détecté      — score au-dessus du seuil, ou marque usurpée par sous-domaine ;
      à vérifier   — page hébergée sur une plateforme grand public : ni saine ni condamnée ;
      non détecté  — le service dit « légitime » là où il ne devrait pas.
    """
    from src.serving import deception_of_known_brand, hosted_on_platform, predict, threshold

    s = predict(urls)
    plat = np.array([hosted_on_platform(u) for u in urls])
    tromp = np.array([deception_of_known_brand(u) for u in urls])
    detecte = (s >= threshold()) | tromp
    a_verifier = ~detecte & plat
    return {
        "n": len(urls),
        "detecte_pct": round(100 * float(detecte.mean()), 1),
        "a_verifier_pct": round(100 * float(a_verifier.mean()), 1),
        "non_detecte_pct": round(100 * float((~detecte & ~a_verifier).mean()), 1),
        "usurpation_rattrapee": int((tromp & (s < threshold())).sum()),
        "attendu": "detecte" if positif else "detecte=faute",
        "scores": s,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    from src.serving import threshold

    tr = jeu_tranco(args.seed)
    jeux = {
        "phishtank": (jeu_phishtank(args.n, args.seed).url.tolist(), True),
        "phishtank_bis": (jeu_phishtank(args.n, args.seed + 92).url.tolist(), True),
        "tranco_top10000": (tr[tr.rang <= 10_000].sample(args.n, random_state=args.seed + 4).url.tolist(), False),
        "tranco_10000_100000": (tr[(tr.rang > 10_000) & (tr.rang <= 100_000)].sample(args.n, random_state=args.seed).url.tolist(), False),
    }

    t0 = time.time()
    res = {"date_mesure": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seuil_servi": round(threshold(), 4)}
    for nom, (urls, positif) in jeux.items():
        bloc = tableau(nom, urls, positif)
        scores = bloc.pop("scores")
        res[nom] = bloc
        print(f"{nom:22s} n={bloc['n']:5d}  détecté {bloc['detecte_pct']:5.1f} %  "
              f"à vérifier {bloc['a_verifier_pct']:5.1f} %  non détecté {bloc['non_detecte_pct']:5.1f} %")
        if positif:
            pt = pd.DataFrame({"url": urls, "score": scores})
            pt["annee"] = pd.to_datetime(jeu_phishtank(args.n, args.seed).submission_time, utc=True).dt.year
            res.setdefault("par_annee", {})[nom] = {
                str(int(a)): dict(n=int(len(g)), detecte_pct=round(100 * float((g.score >= threshold()).mean()), 1))
                for a, g in pt.groupby("annee") if len(g) >= 20}

    # pouvoir de séparation, indépendant du seuil choisi
    from sklearn.metrics import roc_auc_score
    from src.serving import predict

    neg = np.r_[predict(jeux["tranco_top10000"][0]), predict(jeux["tranco_10000_100000"][0])]
    pos = predict(jeux["phishtank"][0])
    res["auc_externe"] = round(float(roc_auc_score(np.r_[np.ones(len(pos)), np.zeros(len(neg))], np.r_[pos, neg])), 4)
    res["latence_ms_par_url"] = round(1000 * (time.time() - t0) / 4000, 1)
    SORTIE.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nAUC externe (PhishTank vs Tranco) : {res['auc_externe']}")
    print(f"écrit dans {SORTIE.relative_to(RACINE)}")


if __name__ == "__main__":
    main()
