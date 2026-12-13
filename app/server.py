"""
ClairLien — Vérifiez un lien. Comprenez pourquoi.
API d'analyse d'URLs avec explications claires.
"""

import os
import re
import time
from urllib.parse import urlparse
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from src.xai_explainer import PhishGuardExplainer

app = FastAPI(
    title="ClairLien API",
    description="Vérificateur d'URL qui explique ses décisions — analyse, score et raisons en clair",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

explainer = PhishGuardExplainer(models_dir="models")


class DynamicContextInput(BaseModel):
    domain_age_days: Optional[float] = None
    dns_valid_records: Optional[float] = None
    tls_cert_trust_score: Optional[float] = None
    redirect_count: Optional[float] = None
    has_cross_domain_redirect: Optional[float] = None
    has_external_form_action: Optional[float] = None
    external_resources_ratio: Optional[float] = None
    dom_obfuscation_flags: Optional[float] = None


class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, description="URL à vérifier")
    dynamic_context: Optional[DynamicContextInput] = None
    top_k_shap: int = Field(default=14, ge=5, le=43)


class BatchAnalyzeRequest(BaseModel):
    urls: List[str] = Field(..., min_length=1, max_length=100)


PRESET_SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "phish_subdomain_paypal",
        "title": "Fausse page PayPal (paypal dans le sous-domaine)",
        "category": "Lien piégé",
        "badge": "Critique",
        "url": "https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201",
        "dynamic_context": None,
        "description": "Le nom paypal.com est placé en sous-domaine d’un domaine en .xyz. Le vrai domaine est secure-verify-account.xyz.",
    },
    {
        "id": "phish_typo_leet",
        "title": "Fausse page PayPal (paypa1 avec un 1)",
        "category": "Lien piégé",
        "badge": "Critique",
        "url": "https://www.paypa1-security.com/signin",
        "dynamic_context": None,
        "description": "Imitation : le l est remplacé par un 1. À l’œil nu, ça ressemble à paypal.",
    },
    {
        "id": "phish_punycode_apple",
        "title": "Fausse page Apple (caractères qui se ressemblent)",
        "category": "Lien piégé",
        "badge": "Critique",
        "url": "https://www.xn--pple-43d.com/auth/signin",
        "dynamic_context": None,
        "description": "Domaine en Punycode : xn--pple-43d.com ressemble à apple.com mais utilise une lettre cyrillique.",
    },
    {
        "id": "phish_ngrok_attijari",
        "title": "Fausse banque marocaine via tunnel temporaire",
        "category": "Lien piégé",
        "badge": "Critique",
        "url": "https://attijariwafa-secure-a8f921.ngrok-free.app/login/auth.html",
        "dynamic_context": None,
        "description": "Hébergé sur ngrok-free.app : un tunnel gratuit qui donne un cadenas HTTPS mais n’est pas la banque.",
    },
    {
        "id": "phish_raw_ip_owa",
        "title": "Adresse IP nue (pas de nom de domaine)",
        "category": "Lien piégé",
        "badge": "Critique",
        "url": "http://185.220.101.44:8080/microsoft/owa/auth/logon.aspx",
        "dynamic_context": None,
        "description": "Lien qui pointe directement vers une adresse IP et un port 8080. Aucune entreprise sérieuse ne fait ça.",
    },
    {
        "id": "phish_compromised_wp",
        "title": "Site piraté qui héberge une fausse page Ameli",
        "category": "Lien piégé",
        "badge": "Critique",
        "url": "https://www.boulangerie-portal.fr/wp-includes/js/tinymce/plugins/compat3x/ameli/login.php?user=assure@mail.fr",
        "dynamic_context": None,
        "description": "Site de boulangerie piraté. La fausse page se cache au fond de /wp-includes/...",
    },
    {
        "id": "phish_open_redirect",
        "title": "Lien avec @ qui trompe l’œil",
        "category": "Lien piégé",
        "badge": "Critique",
        "url": "https://login.microsoft.com@portal-session.top/auth/signin.php",
        "dynamic_context": None,
        "description": "Le navigateur ignore ce qui est avant le @. La vraie destination est portal-session.top.",
    },
    {
        "id": "phish_stealth_dom",
        "title": "Lien sobre mais domaine très récent + page piégée",
        "category": "Cas trompeur",
        "badge": "Inspection Complète",
        "url": "https://www.portail-interne.fr/connexion",
        "dynamic_context": {
            "domain_age_days": 3,
            "dns_valid_records": 0,
            "tls_cert_trust_score": 0.25,
            "redirect_count": 2,
            "has_cross_domain_redirect": 1,
            "has_external_form_action": 1,
            "external_resources_ratio": 0.85,
            "dom_obfuscation_flags": 2,
        },
        "description": "À première vue le lien est propre, mais le domaine a 3 jours et le formulaire envoie les mots de passe ailleurs.",
    },
    {
        "id": "legit_paypal_official",
        "title": "Vraie page PayPal",
        "category": "Lien sain",
        "badge": "Légitime",
        "url": "https://www.paypal.com/signin?lang=fr",
        "dynamic_context": None,
        "description": "Le vrai domaine paypal.com, même avec /signin dans l’adresse.",
    },
    {
        "id": "legit_attijari_official",
        "title": "Vraie page Attijariwafa Bank",
        "category": "Lien sain",
        "badge": "Légitime",
        "url": "https://www.attijariwafabank.com/fr/espace-client",
        "dynamic_context": None,
        "description": "Site officiel de la banque, correctement reconnu.",
    },
    {
        "id": "legit_github_deep",
        "title": "Lien GitHub très long (test anti-biais)",
        "category": "Lien sain",
        "badge": "Légitime",
        "url": "https://github.com/scikit-learn/scikit-learn/pull/1492/commits/8f92a1c4b7e2d3019a",
        "dynamic_context": None,
        "description": "Lien long mais sain : le système ne pénalise pas la longueur si le domaine est de confiance.",
    },
    {
        "id": "legit_smb_morocco",
        "title": "Site d’une petite entreprise locale (.ma)",
        "category": "Lien sain",
        "badge": "Légitime",
        "url": "https://www.clinique-moderne.ma/contact",
        "dynamic_context": None,
        "description": "Petit site local non classé Tranco, mais sain : reconnu comme légitime.",
    },
]


def normalize_url(raw: str) -> tuple[str | None, str | None]:
    """Ramène une saisie à une adresse analysable.

    Renvoie (url, None) si la saisie tient debout, (None, message) sinon.
    Une adresse sans schéma reçoit https:// ; le reste est vérifié.
    """
    text = (raw or "").strip().strip('"').strip("'")
    if not text:
        return None, "Merci d’indiquer un lien à vérifier."
    if any(ch.isspace() for ch in text):
        return None, f"« {text[:60]} » n’est pas une adresse : elle contient un espace."
    if "://" not in text:
        text = "https://" + text.lstrip("/")
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        return None, "Seules les adresses http et https peuvent être analysées."
    host = (parsed.hostname or "").strip(".")
    if not host:
        return None, "Cette adresse n’a pas de nom de domaine."
    is_ip = re.fullmatch(r"[0-9.]+", host) is not None
    if not is_ip and ("." not in host or len(host) > 253 or "." not in host.split(".")[-1] + "."):
        return None, f"« {host} » n’est pas un nom de domaine valide."
    if not is_ip and not re.fullmatch(r"[a-zA-Z0-9.\-\u00a1-\uffff]+", host):
        return None, f"« {host} » contient des caractères qui ne peuvent pas figurer dans un domaine."
    return text, None


@app.get("/api/presets")
def get_presets() -> Dict[str, Any]:
    return {"presets": PRESET_SCENARIOS}


@app.get("/api/metrics")
def get_metrics() -> Dict[str, Any]:
    return explainer.eval_report


@app.post("/api/analyze")
def analyze_single_url(req: AnalyzeRequest) -> Dict[str, Any]:
    url_clean, problem = normalize_url(req.url)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    dyn_dict = None
    if req.dynamic_context is not None:
        raw = req.dynamic_context.model_dump()
        if any(v is not None for v in raw.values()):
            dyn_dict = raw
    return explainer.analyze_url(url=url_clean, dynamic_context=dyn_dict, top_k_shap=req.top_k_shap)


@app.post("/api/batch")
def analyze_batch_urls(req: BatchAnalyzeRequest) -> Dict[str, Any]:
    t0 = time.perf_counter()
    results = []
    counts = {"critical": 0, "high": 0, "medium": 0, "safe": 0}
    seen: set[str] = set()
    duplicates = 0
    invalid = 0
    for raw_u in req.urls:
        u, problem = normalize_url(raw_u)
        if problem:
            invalid += 1
            continue
        if u in seen:
            duplicates += 1
            continue
        seen.add(u)
        a = explainer.analyze_url(url=u, dynamic_context=None, top_k_shap=5)
        lvl = a["verdict_level"]
        counts[lvl] = counts.get(lvl, 0) + 1
        top = a["shap_explanation"]["top_contributions"][0] if a["shap_explanation"]["top_contributions"] else None
        sig = a["attack_signatures"][0] if a["attack_signatures"] else {"title": "—", "code": "—"}
        results.append({
            "url": u,
            "hostname": a["url_anatomy"]["hostname"],
            "registrable_domain": a["url_anatomy"]["registrable_domain"],
            "tld": a["url_anatomy"]["tld"],
            "risk_score_pct": a["risk_score_pct"],
            "verdict": a["verdict"],
            "verdict_level": lvl,
            "verdict_color": a["verdict_color"],
            "primary_signature": sig["title"],
            "signature_code": sig["code"],
            "top_shap_feature": top["label_fr"] if top else "—",
            "top_shap_label": (str(top["label_fr"]).split("(")[0].strip() if top else "—"),
            "top_shap_value": top["shap_log_odds"] if top else 0.0,
            "top_shap_narrative": top["narrative_fr"] if top else "",
            "consensus": a["model_consensus"],
        })
    elapsed = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "summary": {
            "total": len(results),
            "critical_phishing": counts["critical"],
            "probable_phishing": counts["high"],
            "suspect_gray_zone": counts["medium"],
            "legitimate": counts["safe"],
            "duplicates_skipped": duplicates,
            "invalid_skipped": invalid,
            "total_latency_ms": elapsed,
        },
        "items": results,
    }


@app.get("/api/sample-urls")
def get_sample_urls() -> Dict[str, List[str]]:
    """Douze liens réels tirés du jeu de test aveugle (jamais vus à l'entraînement)."""
    import csv
    path = os.path.join(os.path.dirname(__file__), "..", "data", "splits", "external_test.csv")
    if not os.path.exists(path):
        return {"urls": []}
    phish, safe = [], []
    with open(path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            bucket = phish if row["label"] == "1" else safe
            if len(bucket) < 6:
                bucket.append(row["url"])
            if len(phish) == 6 and len(safe) == 6:
                break
    return {"urls": phish + safe}


STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
os.makedirs(STATIC_DIR, exist_ok=True)

# Sert /static/* (logo, favicon, référentiel des indices) — montage idempotent.
from fastapi.staticfiles import StaticFiles  # noqa: E402
if not any(getattr(r, "name", None) == "static" for r in app.routes):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    p = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(p):
        return HTMLResponse("<h1>Chargement…</h1>")
    return FileResponse(p)
