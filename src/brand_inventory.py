"""Inventaire de marques et détection du décalage d'autorité.

Un lien piégé place le nom d'une marque À GAUCHE du domaine enregistré :
    paypal.com.secure-verify-account.xyz
Le domaine qui gouverne réellement l'adresse est `secure-verify-account.xyz` ;
« paypal » n'est qu'une étiquette décorative. Ce module fournit deux outils :

  * `brands_in_left_of_authority` : repère les marques connues dans la partie
    gauche de l'hôte, quel que soit leur secteur ;
  * `guess_phantom_brand` : repère une marque plausible même absente de
    l'inventaire, en s'appuyant sur la forme du segment (nom propre suivi d'un
    domaine de marque connu, ou segment de marque isolé par un point).
"""
from __future__ import annotations

import re

# Marques suivies de leur domaine officiel, pour distinguer
# « paypal.com.xyz » (usurpation) de « paypal-emploi.fr » (site légitime).
KNOWN_BRANDS = {
    # paiement / banque
    "paypal": {"paypal.com"}, "visa": {"visa.com"}, "mastercard": {"mastercard.com"},
    "stripe": {"stripe.com"}, "revolut": {"revolut.com"}, "wise": {"wise.com"},
    "binance": {"binance.com"}, "coinbase": {"coinbase.com"}, "kraken": {"kraken.com"},
    "attijariwafa": {"attijariwafa.com"}, "attijari": {"attijariwafa.com"},
    "cih": {"cihbank.ma"}, "cihbank": {"cihbank.ma"}, "bmce": {"bmcebank.ma"},
    "banquepopulaire": {"banquepopulaire.fr"}, "bnpparibas": {"bnpparibas.fr"},
    "societegenerale": {"societegenerale.fr"}, "creditagricole": {"credit-agricole.fr"},
    "bp": {"bp.ma", "bp.com"}, "bankofafrica": {"bankofafrica.ma"},
    # technologie
    "apple": {"apple.com"}, "icloud": {"icloud.com"}, "microsoft": {"microsoft.com"},
    "outlook": {"outlook.com"}, "office": {"office.com"}, "office365": {"office365.com"},
    "google": {"google.com"}, "gmail": {"gmail.com"}, "youtube": {"youtube.com"},
    "android": {"android.com"}, "chrome": {"google.com"},
    "amazon": {"amazon.fr", "amazon.com", "amazon.de", "amazon.co.uk"},
    "aws": {"aws.amazon.com"}, "facebook": {"facebook.com"}, "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"}, "messenger": {"messenger.com"}, "linkedin": {"linkedin.com"},
    "twitter": {"twitter.com"}, "x": {"x.com"}, "tiktok": {"tiktok.com"},
    "snapchat": {"snapchat.com"}, "telegram": {"telegram.org"}, "discord": {"discord.com"},
    "github": {"github.com"}, "gitlab": {"gitlab.com"}, "bitbucket": {"bitbucket.org"},
    "dropbox": {"dropbox.com"}, "notion": {"notion.so"}, "slack": {"slack.com"},
    "zoom": {"zoom.us"}, "adobe": {"adobe.com"}, "steam": {"steampowered.com"},
    "spotify": {"spotify.com"}, "netflix": {"netflix.com"}, "disney": {"disneyplus.com"},
    "dhl": {"dhl.com"}, "fedex": {"fedex.com"}, "ups": {"ups.com"},
    "chronopost": {"chronopost.fr"}, "laposte": {"laposte.fr"},
    "colissimo": {"laposte.fr"}, "amazonprime": {"amazon.fr"},
    # services en ligne / éducation
    "overleaf": {"overleaf.com"}, "classroom": {"classroom.google.com"},
    "arena": {"arena.ai"}, "colab": {"colab.research.google.com"},
    "coursera": {"coursera.org"}, "udemy": {"udemy.com"}, "duolingo": {"duolingo.com"},
    "openclassrooms": {"openclassrooms.com"}, "wikipedia": {"wikipedia.org"},
    "canva": {"canva.com"}, "figma": {"figma.com"}, "trello": {"trello.com"},
    "asana": {"asana.com"}, "monday": {"monday.com"}, "airbnb": {"airbnb.com"},
    "booking": {"booking.com"}, "uber": {"uber.com"}, "paylib": {"paylib.fr"},
    # administration / énergie / télécom (Maroc et France)
    "impots": {"impots.gouv.fr"}, "ameli": {"ameli.fr"}, "cpam": {"ameli.fr"},
    "caf": {"caf.fr"}, "ants": {"ants.gouv.fr"}, "poleemploi": {"pole-emploi.fr"},
    "anapec": {"anapec.org"}, "men": {"men.gov.ma"}, "enssup": {"enssup.gov.ma"},
    "inwi": {"inwi.ma"}, "orange": {"orange.fr", "orange.ma"}, "sfr": {"sfr.fr"},
    "bouygues": {"bouyguestelecom.fr"}, "iam": {"iam.ma"}, "maroctelecom": {"iam.ma"},
    "royalairmaroc": {"royalairmaroc.com"}, "ram": {"royalairmaroc.com"},
    "apap": {"apap.ma"}, "albaridbank": {"albaridbank.ma"}, "cihbank": {"cihbank.ma"},
    "cdm": {"cdm.ma"}, "creditdumaroc": {"creditdumaroc.ma"}, "saham": {"saham.ma"},
    "marocposte": {"marocposte.ma", "laposte.ma"}, "cnss": {"cnss.ma"},
    "douane": {"douane.gov.ma"}, "tax.gov": {"tax.gov.ma"}, "dgi": {"tax.gov.ma"},
    "consulat": {"consulat.ma"}, "marocartisanat": {"artisanat.gov.ma"},
}

# Marques fortes : un mot-clé de cette liste à gauche d'un domaine suffit à
# faire exception au décalage d'autorité. Les autres entrées ne servent qu'à la
# distance d'édition (bancaire et télécom très imités, mais trop courts :
# « bp », « cih » se retrouvent dans des marques parfaitement innocentes).
STRONG_BRANDS = {
    "paypal", "visa", "mastercard", "stripe", "revolut", "wise", "binance",
    "coinbase", "kraken", "attijariwafa", "attijari", "cihbank", "bmce",
    "bankofafrica", "apple", "icloud", "microsoft", "outlook", "office365",
    "google", "gmail", "youtube", "amazon", "aws", "facebook", "instagram",
    "whatsapp", "linkedin", "dropbox", "netflix", "steam", "dhl", "fedex",
    "chronopost", "laposte", "amazonprime", "overleaf", "classroom",
    "wikipedia", "canva", "spotify", "airbnb", "booking", "uber",
    "impots", "ameli", "cpam", "caf", "ants", "poleemploi", "anapec",
    "inwi", "orange", "sfr", "bouygues", "iam", "maroctelecom",
    "royalairmaroc", "apap", "albaridbank", "cdm", "creditdumaroc",
    "marocposte", "cnss", "douane",
}

_TOKEN = re.compile(r"[a-z0-9-]{3,}")
_KNOWN = {k for k in KNOWN_BRANDS}
# suffixes qui trahissent un domaine de marque recopié dans un sous-domaine
_BRAND_TLDS = (".com", ".fr", ".ma", ".net", ".org", ".co", ".io", ".app", ".ai", ".de", ".uk")


def brands_in_left_of_authority(left: str) -> list[str]:
    """Marques de l'inventaire présentes dans la partie gauche de l'hôte."""
    left = (left or "").lower()
    hits = []
    for brand in sorted(_KNOWN, key=len, reverse=True):
        if re.search(rf"(?:^|[.\-_]){re.escape(brand)}(?:[.\-_]|$)", left):
            hits.append(brand)
    return hits


def guess_phantom_brand(left: str) -> str | None:
    """Marque probable non inventoriée.

    Deux formes suffisent :
      * un segment isolé suivi d'un domaine de marque (« paypal.com. » dans
        paypal.com.secure-xyz.tld) : le nom de domaine officiel est recopié ;
      * un segment de marque collé à un vocabulaire d'hameçonnage
        (« apple-id », « netflix-billing »).
    """
    left = (left or "").lower()
    if not left:
        return None
    for tld in _BRAND_TLDS:
        m = re.search(rf"([a-z0-9\-]{{3,}}){re.escape(tld)}(?:[.\-_]|$)", left)
        if m and m.group(1) not in ("www", "mail", "login", "secure", "account"):
            return m.group(1)
    words = [w for w in _TOKEN.findall(left) if not w.isdigit()]
    bait = {"secure", "verify", "login", "signin", "account", "update", "confirm",
            "support", "service", "billing", "auth", "portal", "session", "alert"}
    for w in words:
        for b in words:
            if w != b and b in bait and len(w) >= 4 and w not in bait:
                return w
    return None
