"""Chaîne de scoring réellement servie, partagée par l'API et l'évaluation.

Un même lien doit recevoir le même score, qu'il soit analysé par l'interface,
par le script d'évaluation ou par le test terrain. Ce module existe parce que
ce n'était pas le cas : l'API appliquait un garde-fou lexical que l'évaluation
ignorait, et les deux mesures divergeaient.
"""
from __future__ import annotations

import os
from functools import lru_cache

import joblib
import numpy as np
import pandas as pd

from src.feature_extractor import FEATURE_NAMES, extract_url_features, reputation_rank_of
from src.feature_extractor import split_hostname_parts
from src.xai_explainer import _extract_morph_text, normalize_url_input

MODELS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "models")


def _lg(p, eps: float = 1e-6):
    p = np.clip(p, eps, 1 - eps)
    return np.log(p / (1 - p))


@lru_cache(maxsize=1)
def _bundle():
    return joblib.load(os.path.join(MODELS_DIR, "serving_pipeline.joblib"))


def host_facts(url: str) -> tuple[float, bool]:
    """(rang de réputation du domaine enregistré, domaine officiel d'une marque)."""
    from src.brand_inventory import KNOWN_BRANDS

    _, parsed = normalize_url_input(url)
    host = (parsed.netloc or "").lower().split("@")[-1]
    _, dom, tld = split_hostname_parts(host)
    domaine = f"{dom}.{tld}" if tld else dom
    officiel = any(domaine == off or domaine.endswith("." + off)
                   for offs in KNOWN_BRANDS.values() for off in offs)
    return reputation_rank_of(domaine), officiel


def lexical_gate(tree_logit: float, domain_rank: float, official: bool) -> float:
    """Poids du score lexical dans le mélange.

    Trois raisons de le réduire, jamais de l'annuler :

    * l'arbre est catégorique (`web.whatsapp.com` : 0,001 contre 0,985 pour la
      lecture de caractères) — deux avis inconciliables ne valent pas un avis ;
    * le domaine est dans les mille premiers du web : sa forme n'apprend rien
      de son honnêteté, seuls le sous-domaine et le chemin portent un piège ;
    * c'est le domaine officiel d'une marque suivie : même raison, en plus net.
    """
    gate = 1.0 - min(1.0, abs(tree_logit) / 4.0)
    if domain_rank <= 1_000:
        gate = min(gate, 0.25)
    if official:
        gate = min(gate, 0.08)
    return gate


PLATEFORMES = (
    "google.com", "docs.google.com", "drive.google.com", "sites.google.com",
    "youtube.com", "blogspot.com", "microsoft.com", "sharepoint.com",
    "onedrive.live.com", "office.com", "live.com", "outlook.com",
    "adobe.com", "box.com", "dropbox.com", "jotform.com", "zoom.us",
    "notion.so", "github.io", "gitlab.io", "web.app", "firebaseapp.com",
    "amazonaws.com", "cloudfront.net", "azureedge.net", "weebly.com",
    "wixsite.com", "wordpress.com", "canva.com", "typeform.com", "forms.gle",
    "linkedin.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
    "t.me", "wa.me", "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "qrco.de", "q-r.to", "ead.me", "rb.gy", "shorturl.at", "rebrand.ly",
    "linktr.ee", "linkin.bio", "beacons.ai", "carrd.co", "smore.com",
    "hsforms.com", "hubspotlinks.com", "mailchi.mp", "sendgrid.net",
    "constantcontact.com", "campaign-archive.com", "list-manage.com",
)


# Domaines où le chemin porte le contenu : le raccourcisseur, le dépôt de
# formulaires, le partage de fichiers. L'hôte seul ne dit rien, l'adresse complète
# non plus : on préfère l'aveu d'ignorance.
CONTENU_DANS_LE_CHEMIN = (
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "qrco.de", "q-r.to",
    "ead.me", "rb.gy", "shorturl.at", "rebrand.ly", "linktr.ee", "linkin.bio",
    "beacons.ai", "carrd.co", "smore.com", "mailchi.mp", "hsforms.com",
    "typeform.com", "jotform.com", "forms.gle", "wa.me", "t.me", "mailchimp.com",
)
# Hébergeurs où l'on publie une page : c'est le sous-domaine qui est choisi par
# l'auteur (docs.google.com, mon-site.blogspot.com, gist.github.io…).
# Le domaine nu de la marque (www.google.com) n'est pas une page publiée : le
# traiter comme tel affichait la page d'accueil de Google en « zone grise » à
# zéro point.


def hosted_on_platform(url: str) -> bool:
    """L'adresse pointe-t-elle vers un contenu publié par un tiers ?

    Une page `docs.google.com/…` ou un lien `qrco.de/…` ne dit rien par sa
    forme : le contenu, lui, est choisi par l'attaquant. Le modèle note la forme,
    donc il répond « sain » ; l'aveu d'ignorance est plus honnête qu'un zéro.
    """
    _, parsed = normalize_url_input(url)
    host = (parsed.netloc or "").lower().split("@")[-1].split(":")[0]
    chemin = (parsed.path or "/").lower()
    if host in CONTENU_DANS_LE_CHEMIN or host.removeprefix("www.") in CONTENU_DANS_LE_CHEMIN:
        return True
    # partage de fichiers : c'est le chemin qui désigne le document
    if host.removeprefix("www.") in ("dropbox.com", "box.com", "1drv.ms") and chemin.startswith(("/s/", "/sh/", "/file")):
        return True
    return any(host != p and host != "www." + p and host.endswith("." + p) for p in PLATEFORMES)


def host_popularity_rank(host: str) -> float:
    """Meilleur rang de réputation parmi les suffixes de l'hôte (∞ si inconnu).

    `split_hostname_parts` ne connaît pas les suffixes publics composés
    (`google.co.nz` y devient `co.nz`) : on interroge donc les suffixes réels
    plutôt que d'inventer un découpage.
    """
    parts = host.split(".")
    candidats = [host] + [".".join(parts[i:]) for i in range(1, len(parts) - 1)]
    rangs = [reputation_rank_of(c) for c in candidats]
    rangs = [float(r) for r in rangs if r is not None]
    return min(rangs) if rangs else float("inf")


def deception_of_known_brand(url: str) -> bool:
    """Une marque suivie apparaît-elle là où elle n'a rien à faire ?

    Trois emplacements servent aux attaquants : la partie avant l'arobe
    (`login.microsoft.com@portal-session.top`), le premier label
    (`paypal.com.secure-verify-account.xyz`) et le chemin
    (`boulangerie-portal.fr/login/paypal`). On ne regarde pas les suffixes du
    domaine : `google.co.nz` est un vrai Google, pas un leurre.
    """
    from src.brand_inventory import KNOWN_BRANDS

    _, parsed = normalize_url_input(url)
    netloc = (parsed.netloc or "").lower()
    avant_arobe, _, host = netloc.rpartition("@")
    host = host.split(":")[0]
    if not host:
        return False
    # un hôte bien classé au monde n'est pas un domaine d'usurpation
    if host_popularity_rank(host) <= 200_000:
        return False
    # le domaine officiel de la marque n'est pas une usurpation : cihbank.ma
    # contient « cihbank » et se retrouvait pourtant signalé comme leurre.
    from src.brand_inventory import KNOWN_BRANDS
    labels = [x for x in host.split(".") if x]
    for nom in KNOWN_BRANDS:
        if nom in labels and any(".".join(labels[i:]) in known
                                 for i in range(len(labels)) for known in KNOWN_BRANDS[nom]):
            return False
    premier_label = host.split(".")[0]
    leurre = f"{avant_arobe} {premier_label} {parsed.path or ''}".lower()
    leurre = leurre.replace("-", "").replace(".", "").replace("_", "")
    return any(len(nom) >= 5 and nom in leurre for nom in KNOWN_BRANDS)


def predict(urls: list[str]) -> np.ndarray:
    """Score 0-1 du modèle servi, garde-fou lexical compris."""
    b = _bundle()
    nlp, xgb, blender, no_nlp = b["nlp"], b["xgb"], b["blender"], b["features_without_nlp"]
    morphs = [_extract_morph_text(u) for u in urls]
    p_nlp = nlp.predict_proba(morphs)[:, 1]

    rows = [extract_url_features(u, dynamic_context=None, nlp_score=float(p))
            for u, p in zip(urls, p_nlp)]
    X = pd.DataFrame(rows, columns=FEATURE_NAMES)
    z_tree = _lg(xgb.predict_proba(X[no_nlp].fillna(0))[:, 1])

    gates = np.array([lexical_gate(float(z), *host_facts(u)) for z, u in zip(z_tree, urls)])
    Z = np.column_stack([z_tree, _lg(p_nlp) * gates])
    return blender.predict_proba(Z)[:, 1]


def threshold() -> float:
    return float(_bundle().get("threshold", 0.5))
