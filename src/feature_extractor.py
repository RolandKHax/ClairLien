"""
Module d'extraction des 43 caractéristiques (features) multi-familles et d'analyse anatomique d'URL.
Couvre :
  1. Caractéristiques Lexicales & Statistiques (14 features)
  2. Caractéristiques Structurelles & Syntaxiques (10 features)
  3. Détection d'Évasion, Marques & Sémantique Cyber (9 features dont score NLP)
  4. Domaine, Réseau, DNS & TLS (5 features)
  5. Comportement, Redirections & Contenu HTML/DOM (5 features)
"""

import ipaddress
import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlparse

import numpy as np


# ============================================================================
# 1. RÉFÉRENTIELS MÉTIER CYBERSÉCURITÉ (MARQUES, TLD, HÉBERGEURS, MOTS-CLÉS)
# ============================================================================

# Marques fréquemment ciblées (Global, France, Maroc/Afrique francophone) et leurs domaines officiels
PROTECTED_BRANDS: Dict[str, List[str]] = {
    "paypal": ["paypal.com", "paypal.me"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com", "azure.com", "sharepoint.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "google.fr", "google.co.ma", "gmail.com", "youtube.com", "googleapis.com", "docs.google.com", "drive.google.com"],
    "amazon": ["amazon.com", "amazon.fr", "amazon.de", "amazon.co.uk", "aws.amazon.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com", "lnkd.in"],
    "dhl": ["dhl.com", "dhl.fr", "dhl.de"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "chronopost": ["chronopost.fr"],
    "laposte": ["laposte.fr", "laposte.net"],
    "ameli": ["ameli.fr"],
    "impots": ["impots.gouv.fr", "tax.gov.ma"],
    "orange": ["orange.fr", "orange.ma", "orange.com"],
    "sfr": ["sfr.fr"],
    "bouygues": ["bouyguestelecom.fr"],
    "free": ["free.fr"],
    "inwi": ["inwi.ma"],
    "maroctelecom": ["iam.ma"],
    "creditagricole": ["credit-agricole.fr", "creditagricole.ma"],
    "bnpparibas": ["bnpparibas.com", "mabanque.bnpparibas", "bmci.ma"],
    "societegenerale": ["societegenerale.fr", "sgmaroc.com"],
    "boursorama": ["boursorama.com", "boursobank.com"],
    "attijariwafa": ["attijariwafabank.com", "attijarinet.com.ma"],
    "cihbank": ["cihbank.ma", "cihnet.co.ma"],
    "banquepopulaire": ["banquepopulaire.fr", "gbp.ma", "chaabi.ma"],
    "bmce": ["bankofafrica.ma", "bmcedirect.ma"],
    "baridbank": ["albaridbank.ma"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "metamask": ["metamask.io"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "adobe": ["adobe.com"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "github": ["github.com", "github.io"],
    "stripe": ["stripe.com"],
}

# --- Référentiel Tranco chargé depuis disque (fallback : set embarqué) --------
def _load_tranco_reference() -> set:
    """Charge data/tranco_top100k.txt (1 domaine par ligne) si présent.
    Le fichier est la référence de réputation ; le set embarqué reste le secours
    pour un déploiement sans données (mode hors-ligne)."""
    from pathlib import Path
    candidates = [
        Path(__file__).resolve().parents[1] / "data" / "tranco_top100k.txt",
        Path.cwd() / "data" / "tranco_top100k.txt",
    ]
    for path in candidates:
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    doms = {line.strip().lower()
                            for line in fh if line.strip() and not line.startswith("#")}
                if len(doms) > 1000:
                    return doms
            except OSError:
                continue
    return set()


# Classement condensé des domaines mondiaux/régionaux de haute réputation (secours embarqué)
_TOP_TRANCO_EMBEDDED = set(
    [
        "wikipedia.org", "github.com", "stackoverflow.com", "python.org", "mozilla.org",
        "w3.org", "ietf.org", "cloudflare.com", "akamai.com", "fastly.com",
        "nytimes.com", "lemonde.fr", "lefigaro.fr", "hespress.com", "medi1tv.com",
        "bbc.co.uk", "bbc.com", "cnn.com", "reuters.com", "bloomberg.com",
        "reddit.com", "twitter.com", "x.com", "tiktok.com", "pinterest.com",
        "spotify.com", "twitch.tv", "discord.com", "slack.com", "zoom.us",
        "notion.so", "figma.com", "canva.com", "trello.com", "atlassian.com",
        "salesforce.com", "oracle.com", "ibm.com", "intel.com", "nvidia.com",
        "ubuntu.com", "debian.org", "apache.org", "npmjs.com", "pypi.org",
        "medium.com", "arxiv.org", "nature.com", "sciencedirect.com", "ieee.org",
        "booking.com", "airbnb.com", "tripadvisor.com", "expedia.com", "uber.com",
        "ebay.com", "aliexpress.com", "walmart.com", "target.com", "ikea.com",
        "fnac.com", "cdiscount.com", "decathlon.fr", "carrefour.fr", "jumia.ma",
        "avito.ma", "menara.ma", "map.ma", "cnss.ma", "ancfcc.gov.ma",
        "service-public.fr", "gouv.fr", "caf.fr", "urssaf.fr", "doctolib.fr",
        "mit.edu", "stanford.edu", "harvard.edu", "ox.ac.uk", "um5.ac.ma", "uca.ma",
    ]
    + [dom for dom_list in PROTECTED_BRANDS.values() for dom in dom_list]
)

TRANCO_REFERENCE = _load_tranco_reference()
TOP_TRANCO_DOMAINS = _TOP_TRANCO_EMBEDDED | TRANCO_REFERENCE

# Rang Tranco du domaine enregistré : la réputation est une position, pas un
# oui/non. Un domaine classé 4 000e et un domaine absent ne sont pas comparables.
def _load_reputation_ranks() -> dict:
    """Rang de réputation fusionné : Tranco (100 k) puis Majestic (1 M).

    Un seul classement ne suffit pas. Tranco couvre les sites mondiaux mais
    ignore la longue traîne nationale — la Banque Al-Maghrib, l'OCP ou une
    école marocaine en sont absentes, ce qui les fait passer pour des domaines
    inconnus donc suspects. Majestic couvre un million de domaines et les
    classe. On garde un rang unique : 1 = le plus réputé, 1 000 001 = inconnu.
    """
    import json
    from pathlib import Path
    base = Path(__file__).resolve().parents[1]
    ranks: dict[str, float] = {}

    # 1. Tranco (les 100 000 premiers) : le classement de référence
    for path in (base / "data" / "tranco_top100k.txt", Path.cwd() / "data" / "tranco_top100k.txt"):
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    for i, line in enumerate(fh, 1):
                        d = line.strip().lower()
                        if d and not d.startswith("#"):
                            ranks.setdefault(d, float(i))
                break
            except OSError:
                continue

    # 2. Majestic : la longue traîne, décalée après Tranco
    offset = 100_000
    for path in (base / "data" / "majestic_ranks.json", Path.cwd() / "data" / "majestic_ranks.json"):
        if path.is_file():
            try:
                for d, r in json.loads(path.read_text(encoding="utf-8")).items():
                    ranks.setdefault(d, float(offset + int(r)))
                break
            except (OSError, ValueError):
                continue
    return ranks


REPUTATION_RANKS = _load_reputation_ranks()
RANK_UNKNOWN = 1_500_000.0


def reputation_rank_of(registrable_domain: str) -> float:
    """Rang du domaine enregistré ; RANK_UNKNOWN s'il est absent des classements."""
    return float(REPUTATION_RANKS.get(registrable_domain, RANK_UNKNOWN))


# Extensions TLD à haut risque (APWG / Spamhaus / PhishTank stats)
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "icu", "click",
    "loan", "work", "zip", "mov", "rest", "fit", "cam", "monster", "online",
    "site", "vip", "shop", "sbs", "cfd", "cyou", "live", "support", "help",
    "security", "account", "verify", "win", "bid", "stream", "download", "xin",
    "gdn", "men", "date", "faith", "review", "trade", "party", "science",
}

# Raccourcisseurs d'URL connus
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "ow.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "tiny.cc", "buff.ly", "bit.do", "v.gd",
    "soo.gd", "s.id", "clck.ru", "qr.ae", "t.ly", "bl.ink",
}

# Hébergeurs gratuits, tunnels et DNS dynamiques souvent détournés pour héberger des kits
FREE_HOSTING_AND_TUNNELS = {
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "000webhostapp.com",
    "weebly.com", "blogspot.com", "firebaseapp.com", "web.app", "pages.dev",
    "vercel.app", "netlify.app", "glitch.me", "repl.co", "duckdns.org",
    "ddns.net", "no-ip.org", "no-ip.com", "hopto.org", "zapto.org",
    "workers.dev", "onrender.com", "surge.sh", "awardspace.com", "infinityfreeapp.com",
}

# Mots-clés sensibles d'ingénierie sociale (Anglais & Français)
SENSITIVE_WORDS = [
    "login", "signin", "sign-in", "logon", "verify", "verification", "update",
    "secure", "security", "account", "banking", "confirm", "confirmation",
    "wallet", "suspended", "suspend", "password", "passcode", "credential",
    "auth", "authenticate", "unlock", "validate", "validation", "recover",
    "recovery", "billing", "invoice", "facture", "paiement", "remboursement",
    "amende", "colis", "livraison", "douane", "urgent", "alerte", "client",
    "espace-client", "connexion", "identifiant", "securite", "webmail", "owa",
]

# Suffixes publics multi-segments courants (pour extraire correctement le domaine enregistrable)
MULTI_PART_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.ma", "net.ma", "org.ma", "ac.ma", "gov.ma", "press.ma", "com.ma",
    "gouv.fr", "asso.fr", "nom.fr", "com.br", "com.mx", "com.tr", "co.jp",
    "co.kr", "co.in", "com.cn", "com.sg", "co.za", "com.ng", "com.eg",
}


# ============================================================================
# 2. MÉTADONNÉES OFFICIELLES DES 43 FEATURES (POUR MODÈLE, SHAP & DASHBOARD)
# ============================================================================

FEATURE_METADATA: List[Dict[str, Any]] = [
    # --- Famille 1 : Lexicale & Statistique (14) ---
    {"name": "url_length", "label_fr": "Longueur totale de l'URL", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "car."},
    {"name": "hostname_length", "label_fr": "Longueur du nom d'hôte", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "car."},
    {"name": "path_length", "label_fr": "Longueur du chemin après le domaine", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "car."},
    {"name": "query_length", "label_fr": "Longueur des paramètres après le point d'interrogation", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "car."},
    {"name": "digit_ratio_url", "label_fr": "Proportion de chiffres (adresse)", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "ratio"},
    {"name": "digit_ratio_hostname", "label_fr": "Proportion de chiffres (nom d'hôte)", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "ratio"},
    {"name": "special_char_ratio", "label_fr": "Proportion de caractères spéciaux", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "ratio"},
    {"name": "uppercase_ratio", "label_fr": "Proportion de majuscules", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "ratio"},
    {"name": "vowel_consonant_ratio", "label_fr": "Ratio voyelles / consonnes (nom d'hôte)", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "ratio"},
    {"name": "entropy_url", "label_fr": "Entropie de Shannon (URL)", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "bits"},
    {"name": "entropy_hostname", "label_fr": "Variété des caractères (nom d'hôte)", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "bits"},
    {"name": "longest_token_hostname", "label_fr": "Plus long bloc de caractères (nom d'hôte)", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "car."},
    {"name": "avg_token_length", "label_fr": "Longueur moyenne des tokens", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "car."},
    {"name": "hex_encoding_count", "label_fr": "Encodages hexadécimaux (%XX)", "family": "Lexicale & Statistique", "is_dynamic": False, "unit": "occ."},

    # --- Famille 2 : Structurelle & Syntaxique (10) ---
    {"name": "num_dots", "label_fr": "Nombre de points (.)", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "occ."},
    {"name": "num_hyphens_hostname", "label_fr": "Tirets (-) dans le nom d'hôte", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "occ."},
    {"name": "num_underscores", "label_fr": "Tirets bas (_) dans l'URL", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "occ."},
    {"name": "num_slashes", "label_fr": "Profondeur du chemin (/)", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "niveaux"},
    {"name": "num_query_params", "label_fr": "Nombre de paramètres dans l'adresse", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "param."},
    {"name": "subdomain_depth", "label_fr": "Profondeur de sous-domaines", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "niveaux"},
    {"name": "subdomain_of_known_domain", "label_fr": "Sous-domaine d'un domaine établi", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "bool"},
    {"name": "has_at_symbol", "label_fr": "Présence du symbole @", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "bool"},
    {"name": "has_double_slash_path", "label_fr": "Double slash (//) dans le chemin", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "bool"},
    {"name": "has_ip_address", "label_fr": "Hôte sous forme d'adresse IP", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "bool"},
    {"name": "has_non_standard_port", "label_fr": "Port réseau non-standard", "family": "Structurelle & Syntaxique", "is_dynamic": False, "unit": "bool"},

    # --- Famille 3 : Anti-Évasion, Marques & Sémantique Cyber (9) ---
    {"name": "sensitive_words_count", "label_fr": "Mots-clés sensibles (Login/Urgence)", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "mots"},
    {"name": "brand_in_subdomain_or_path", "label_fr": "Marque usurpée dans le sous-domaine ou le chemin", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "brand_left_of_domain", "label_fr": "Marque placée à gauche du domaine", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "brand_on_unknown_domain", "label_fr": "Marque connue évoquée sur un domaine inconnu", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "min_brand_levenshtein_dist", "label_fr": "Ressemblance avec une marque connue", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "dist."},
    {"name": "has_punycode_or_homograph", "label_fr": "Attaque Homographe / Punycode (xn--)", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "is_suspicious_tld", "label_fr": "Extension de domaine à haut risque", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "is_url_shortener", "label_fr": "Service raccourcisseur d'URL", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "is_free_hosting_or_tunnel", "label_fr": "Hébergeur gratuit / Tunnel / DDNS", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "has_suspicious_file_ext", "label_fr": "Extension de fichier à risque (.php/.exe)", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "bool"},
    {"name": "nlp_char_ngram_score", "label_fr": "Score IA Morphologique (Char N-Grams)", "family": "Anti-Évasion & Marques", "is_dynamic": False, "unit": "prob."},

    # --- Famille 4 : Domaine, Réseau, DNS & TLS (5) ---
    {"name": "is_https", "label_fr": "Protocole chiffré HTTPS", "family": "Domaine, DNS & TLS", "is_dynamic": False, "unit": "bool"},
    {"name": "domain_age_days", "label_fr": "Âge du domaine (WHOIS)", "family": "Domaine, DNS & TLS", "is_dynamic": True, "unit": "jours"},
    {"name": "dns_valid_records", "label_fr": "Enregistrements DNS/MX cohérents", "family": "Domaine, DNS & TLS", "is_dynamic": True, "unit": "bool"},
    {"name": "tls_cert_trust_score", "label_fr": "Score de confiance certificat TLS", "family": "Domaine, DNS & TLS", "is_dynamic": True, "unit": "score"},
    {"name": "domain_in_top_tranco", "label_fr": "Domaine dans le Top Mondial (Tranco)", "family": "Domaine, DNS & TLS", "is_dynamic": False, "unit": "bool"},
    {"name": "tranco_rank", "label_fr": "Rang de réputation du domaine", "family": "Domaine, DNS & TLS", "is_dynamic": False, "unit": "rang"},

    # --- Famille 5 : Comportement, Redirections & Contenu HTML/DOM (5) ---
    {"name": "redirect_count", "label_fr": "Nombre de redirections HTTP/JS", "family": "Comportement, Redirections & DOM", "is_dynamic": True, "unit": "sauts"},
    {"name": "has_cross_domain_redirect", "label_fr": "Redirection vers domaine tiers", "family": "Comportement, Redirections & DOM", "is_dynamic": True, "unit": "bool"},
    {"name": "has_external_form_action", "label_fr": "Formulaire <form> vers domaine externe", "family": "Comportement, Redirections & DOM", "is_dynamic": True, "unit": "bool"},
    {"name": "external_resources_ratio", "label_fr": "Part de ressources chargées ailleurs", "family": "Comportement, Redirections & DOM", "is_dynamic": True, "unit": "ratio"},
    {"name": "dom_obfuscation_flags", "label_fr": "Indicateurs d'obfuscation DOM/JS", "family": "Comportement, Redirections & DOM", "is_dynamic": True, "unit": "score"},
]

FEATURE_NAMES: List[str] = [f["name"] for f in FEATURE_METADATA]
FEATURE_META_BY_NAME: Dict[str, Dict[str, Any]] = {f["name"]: f for f in FEATURE_METADATA}


# ============================================================================
# 3. FONCTIONS UTILITAIRES MATHÉMATIQUES ET LINGUISTIQUES
# ============================================================================

def find_sensitive_words(text: str) -> List[str]:
    """Détecte les mots-clés sensibles d'ingénierie sociale sans faux positifs (ex: évite 'owa' dans 'towards' ou 'auth' dans 'author')."""
    text_clean = unquote(text).lower()
    matched = []
    for w in SENSITIVE_WORDS:
        if w in ("owa", "auth", "client", "free"):
            if re.search(rf"(?:^|[^a-z0-9]){re.escape(w)}(?:$|[^a-z0-9])", text_clean):
                matched.append(w)
        else:
            if w in text_clean:
                matched.append(w)
    return matched


def shannon_entropy(text: str) -> float:
    """Calcule l'entropie de Shannon en bits par caractère : H(X) = -sum(p_i * log2(p_i))."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _deleet_text(s: str) -> str:
    """Normalise les substitutions visuelles courantes (Leet-speak / Homoglyphes ASCII)."""
    s = s.lower()
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    trans = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    })
    return s.translate(trans)


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calcule la distance d'édition de Levenshtein entre deux chaînes."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def split_hostname_parts(hostname: str) -> Tuple[str, str, str]:
    """
    Découpe un nom d'hôte en (subdomain, domain_label, tld).
    Gère les adresses IP et les suffixes publics multi-segments (.co.uk, .gouv.fr, .co.ma...).
    """
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return "", "", ""

    # Cas d'une adresse IP
    if is_ip_hostname(host):
        return "", host, ""

    parts = host.split(".")
    if len(parts) == 1:
        return "", parts[0], ""

    # Vérification des suffixes doubles (ex: gouv.fr, co.ma, co.uk)
    last_two = ".".join(parts[-2:])
    if len(parts) >= 3 and last_two in MULTI_PART_PUBLIC_SUFFIXES:
        tld = last_two
        domain_label = parts[-3]
        subdomain = ".".join(parts[:-3])
    else:
        tld = parts[-1]
        domain_label = parts[-2]
        subdomain = ".".join(parts[:-2])

    return subdomain, domain_label, tld


def is_ip_hostname(hostname: str) -> bool:
    """Détecte si le nom d'hôte est une IPv4, IPv6 ou une IP obfusquée en hexadécimal/décimal."""
    host = hostname.strip("[]").lower()
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # IP en hexadécimal (ex: 0xc0.0xa8.0x01.0x01 ou 0xc0a80101) ou entier pur
    if re.match(r"^(0x[0-9a-f]+(\.0x[0-9a-f]+){0,3}|\d{8,10})$", host):
        return True
    # IPv4 avec octets
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        return True
    return False


def analyze_brand_impersonation(
    subdomain: str, domain_label: str, tld: str, path: str, query: str
) -> Dict[str, Any]:
    """
    Analyse complète des tentatives d'usurpation de marque :
      - Vérifie si le domaine principal enregistré est le domaine officiel d'une marque.
      - Vérifie si une marque est présente dans le sous-domaine ou le chemin d'un domaine tiers.
      - Calcule la distance de Levenshtein minimale (y compris après décodage Leet-speak) entre
        le label du domaine (et ses sous-tokens) et les marques protégées.
    """
    registrable_domain = f"{domain_label}.{tld}" if tld else domain_label
    sub_and_path = f"{subdomain} {path} {query}".lower()
    hostname_left = (subdomain or "").lower()

    # 1. Est-ce un domaine officiel d'une marque ?
    for brand, official_domains in PROTECTED_BRANDS.items():
        if registrable_domain in official_domains or any(
            registrable_domain.endswith("." + od) for od in official_domains
        ):
            return {
                "is_official_brand": True,
                "official_brand_name": brand,
                "brand_in_subdomain_or_path": 0,
                "impersonated_brand": None,
                "min_brand_levenshtein_dist": 1.0,  # 1.0 = Aucun risque de typosquatting
                "typosquatted_brand": None,
                "tranco_rank": reputation_rank_of(registrable_domain),
                "brand_left_of_domain": 0,
                "brand_on_unknown_domain": 0,
            }

    # 2. Usurpation de marque dans le sous-domaine, le chemin ou en combo-squatting (ex: paypal-secure.com)
    impersonated_brand = None
    brand_in_sub_or_path = 0
    # Si le domaine racine est un hébergeur gratuit (ex: ngrok-free.app), on n'analyse que le sous-domaine et le chemin
    if registrable_domain in FREE_HOSTING_AND_TUNNELS:
        full_non_official_text = f"{subdomain}/{path}?{query}".lower()
    else:
        full_non_official_text = f"{subdomain}.{domain_label}/{path}?{query}".lower()

    # On trie les marques de la plus longue à la plus courte pour prioriser les marques spécifiques (ex: attijariwafa avant free)
    for brand in sorted(PROTECTED_BRANDS.keys(), key=len, reverse=True):
        if len(brand) <= 5:
            # Pour les marques courtes (dhl, ups, sfr, free, inwi, bmce, apple, steam, adobe, ameli),
            # on exige une frontière de mot/token pour éviter les faux positifs (ex: "ups" dans "startups" ou "groups")
            pattern = rf"(?:^|[^a-z0-9]){re.escape(brand)}(?:$|[^a-z0-9])"
            if re.search(pattern, full_non_official_text):
                brand_in_sub_or_path = 1
                impersonated_brand = brand
                break
        else:
            if brand in sub_and_path or (brand in domain_label and domain_label != brand):
                brand_in_sub_or_path = 1
                impersonated_brand = brand
                break

    # 3. Calcul de la distance de Typosquatting sur le domain_label et ses tokens séparés par '-'
    candidate_tokens = [domain_label] + [t for t in domain_label.split("-") if len(t) >= 5]
    min_norm_dist = 1.0
    typosquatted_brand = None

    for token in candidate_tokens:
        if not token or len(token) < 5:
            continue
        # On compare aussi chaque sous-token alphabétique ('paypa1security' -> 'paypa1')
        # sinon les domaines agglutinés (paypa1security, attijariwafasecure) passent au travers.
        sub_tokens = [t for t in re.split(r"[^a-z0-9]+", token) if len(t) >= 5]
        tokens_to_test = [token] + sub_tokens + [
            t[:i] + t[i + 1:] for t in sub_tokens for i in range(len(t)) if t[i].isdigit()]
        deleet_tok = _deleet_text(token)
        for brand in PROTECTED_BRANDS:
            if len(brand) < 5:
                continue  # Évite les faux positifs de distance d'édition sur les mots de 3-4 lettres
            for cand in tokens_to_test:
                cand_deleet = _deleet_text(cand)
                raw_dist = levenshtein_distance(cand, brand)
                max_len = max(len(cand), len(brand), 1)
                norm_dist = raw_dist / max_len

                # Variante leet-speak exacte après décodage (paypa1 -> paypal)
                if cand_deleet == brand and cand != brand:
                    norm_dist = min(norm_dist, 0.12)
                elif levenshtein_distance(cand_deleet, brand) == 1 and abs(len(cand_deleet) - len(brand)) <= 1:
                    norm_dist = min(norm_dist, 0.16)

                # Marque contenue exactement dans un domaine non-officiel (combo-squatting)
                if cand == brand:
                    norm_dist = min(norm_dist, 0.08)

                if norm_dist < min_norm_dist:
                    min_norm_dist = norm_dist
                    if norm_dist <= 0.28:
                        typosquatted_brand = brand

    # paypal.com.secure-xyz.tld : la marque est à gauche du domaine enregistré,
    # donc le domaine qui gouverne réellement l'adresse n'est pas celui de la
    # marque. C'est le seul signal d'autorité qui distingue ce cas du lien
    # officiel paypal.com/…, où la marque EST le domaine.
    # brand_left ne vaut que si le domaine qui porte l'adresse est inconnu :
    # classroom.google.com a « classroom » à gauche, mais google.com est un
    # domaine établi — il n'y a aucune usurpation. paypal.com.secure-xyz.tld a
    # « paypal » à gauche d'un domaine que personne ne connaît : là, oui.
    from src.brand_inventory import STRONG_BRANDS, brands_in_left_of_authority
    # On ne retient que les marques fortes : « monday.fr », « x.com » ou « bp.ma »
    # ne doivent pas faire d'un domaine inconnu une usurpation. Les jetons très
    # courts (« bp », « cih », « ram ») servent à la distance d'édition, pas ici.
    branche_gauche = any(b in STRONG_BRANDS for b in brands_in_left_of_authority(hostname_left))
    domaine_etabli = reputation_rank_of(registrable_domain) <= 5_000
    brand_left = int(branche_gauche and not domaine_etabli)
    # Marque connue + domaine inconnu : le link porte un nom de marque, mais le
    # domaine enregistré n'est pas celui de la marque. Deux fois sur trois c'est
    # une usurpation ; on le signale sans en faire une condamnation.
    marque_evoquee = int(branche_gauche or typosquatted_brand is not None)

    return {
        "is_official_brand": False,
        "official_brand_name": None,
        "brand_in_subdomain_or_path": brand_in_sub_or_path,
        "impersonated_brand": impersonated_brand,
        "min_brand_levenshtein_dist": round(float(min_norm_dist), 4),
        "typosquatted_brand": typosquatted_brand,
        "tranco_rank": float(reputation_rank_of(f"{domain_label}.{tld}" if tld else domain_label)),
        "brand_left_of_domain": brand_left,
        "brand_on_unknown_domain": int(marque_evoquee and not domaine_etabli),
    }


# ============================================================================
# 4. EXTRACTEUR PRINCIPAL DES 43 FEATURES
# ============================================================================

def normalize_url_input(raw_url: str) -> Tuple[str, Any]:
    """Assure que l'URL possède un schéma pour que urlparse fonctionne correctement."""
    u = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u_for_parse = "http://" + u
    else:
        u_for_parse = u
    parsed = urlparse(u_for_parse)
    return u, parsed


def extract_url_features(
    url: str,
    dynamic_context: Optional[Dict[str, Any]] = None,
    nlp_score: Optional[float] = None,
) -> Dict[str, float]:
    """
    Extrait le vecteur complet des 43 caractéristiques (features) pour une URL donnée.

    Args:
        url: L'URL à analyser.
        dynamic_context: Dictionnaire optionnel contenant les caractéristiques réseau/DOM
                         (domain_age_days, dns_valid_records, tls_cert_trust_score,
                          redirect_count, has_cross_domain_redirect, has_external_form_action,
                          external_resources_ratio, dom_obfuscation_flags).
                         Si non fourni, ces valeurs valent np.nan (géré nativement par XGBoost).
        nlp_score: Score de probabilité [0..1] issu de la branche NLP Char N-Grams.
                   Si None, calculé par heuristique morphologique de secours ou par le pipeline.
    """
    raw_url, parsed = normalize_url_input(url)
    scheme = (parsed.scheme or "http").lower()

    # Gestion de la présence de '@' dans netloc (ex: https://google.com@evil.com/login)
    netloc_raw = parsed.netloc or ""
    if "@" in netloc_raw:
        real_host_port = netloc_raw.split("@")[-1]
    else:
        real_host_port = netloc_raw

    # Séparation host et port
    port = None
    if ":" in real_host_port and not real_host_port.endswith("]"):
        host_part, port_str = real_host_port.rsplit(":", 1)
        if port_str.isdigit():
            port = int(port_str)
            hostname = host_part.lower()
        else:
            hostname = real_host_port.lower()
    else:
        hostname = real_host_port.lower()

    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    subdomain, domain_label, tld = split_hostname_parts(hostname)
    registrable_domain = f"{domain_label}.{tld}" if tld else domain_label

    # Longueurs de base
    url_len = max(len(raw_url), 1)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)

    # --- FAMILLE 1 : LEXICALE & STATISTIQUE (14 features) ---
    digits_url = sum(c.isdigit() for c in raw_url)
    digits_host = sum(c.isdigit() for c in hostname)
    special_chars = sum(not c.isalnum() for c in raw_url)
    upper_chars = sum(c.isupper() for c in raw_url)

    vowels_host = sum(c in "aeiouy" for c in hostname)
    consonants_host = sum(c.isalpha() and c not in "aeiouy" for c in hostname)
    vowel_consonant_ratio = vowels_host / max(consonants_host, 1)

    ent_url = shannon_entropy(raw_url)
    ent_host = shannon_entropy(hostname)

    host_tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", hostname) if t]
    all_tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", f"{hostname}{path}") if t]
    longest_token_host = max((len(t) for t in host_tokens), default=0)
    avg_token_len = (sum(len(t) for t in all_tokens) / len(all_tokens)) if all_tokens else 0.0

    hex_encoding_count = len(re.findall(r"%[0-9a-fA-F]{2}", raw_url))

    # --- FAMILLE 2 : STRUCTURELLE & SYNTAXIQUE (10 features) ---
    num_dots = raw_url.count(".")
    num_hyphens_hostname = hostname.count("-")
    num_underscores = raw_url.count("_")
    num_slashes = path.count("/")
    num_query_params = (query.count("&") + 1) if query else 0
    subdomain_depth = len([p for p in subdomain.split(".") if p and p != "www"]) if subdomain else 0

    has_at_symbol = int("@" in raw_url)
    # Vérifier la présence de '//' dans le chemin ou la query (après le scheme://)
    rest_after_host = f"{path}?{query}" if query else path
    has_double_slash_path = int("//" in rest_after_host or "http://" in unquote(rest_after_host).lower() or "https://" in unquote(rest_after_host).lower())
    has_ip = int(is_ip_hostname(hostname))
    has_non_standard_port = int(port is not None and port not in (80, 443))

    # --- FAMILLE 3 : ANTI-ÉVASION, MARQUES & SÉMANTIQUE CYBER (9 features) ---
    sensitive_words_count = len(find_sensitive_words(raw_url))

    brand_analysis = analyze_brand_impersonation(subdomain, domain_label, tld, path, query)
    brand_in_subdomain_or_path = int(brand_analysis["brand_in_subdomain_or_path"])
    brand_left_of_domain = int(brand_analysis.get("brand_left_of_domain", 0))
    min_brand_levenshtein_dist = float(brand_analysis["min_brand_levenshtein_dist"])
    tranco_rank = float(brand_analysis.get("tranco_rank", reputation_rank_of(
        f"{domain_label}.{tld}" if tld else domain_label)))

    has_non_ascii = any(ord(c) > 127 for c in raw_url)
    has_punycode = "xn--" in hostname
    has_punycode_or_homograph = int(has_non_ascii or has_punycode)

    is_suspicious_tld = int(tld in SUSPICIOUS_TLDS)
    is_url_shortener = int(registrable_domain in URL_SHORTENERS)
    is_free_hosting_or_tunnel = int(
        registrable_domain in FREE_HOSTING_AND_TUNNELS
        or any(hostname.endswith("." + fh) for fh in FREE_HOSTING_AND_TUNNELS)
    )

    path_lower = path.lower()
    has_suspicious_file_ext = int(
        any(path_lower.endswith(ext) for ext in (".exe", ".apk", ".scr", ".bat", ".msi", ".zip", ".rar", ".iso"))
        or (".php" in path_lower and sensitive_words_count > 0)
    )

    # Score NLP (rempli par le modèle TF-IDF Char N-Gram ou neutre 0.5 par défaut avant inférence)
    nlp_char_ngram_score = float(nlp_score) if nlp_score is not None else np.nan

    # --- FAMILLE 4 : DOMAINE, RÉSEAU, DNS & TLS (5 features) ---
    is_https = int(scheme == "https")
    # Un domaine officiel de marque protégée est réputé de confiance, même s'il est
    # sorti du top 100k Tranco (le classement bouge, l'officialité non).
    _official = analyze_brand_impersonation(subdomain, domain_label, tld, path, query)[
        "is_official_brand"]
    is_top_tranco = int(
        ((reputation_rank_of(registrable_domain) <= 200_000) or _official)
        and not is_free_hosting_or_tunnel
        and not is_url_shortener
    )

    ctx = dynamic_context or {}
    domain_age_days = float(ctx["domain_age_days"]) if ctx.get("domain_age_days") is not None else np.nan
    dns_valid_records = float(ctx["dns_valid_records"]) if ctx.get("dns_valid_records") is not None else np.nan
    tls_cert_trust_score = float(ctx["tls_cert_trust_score"]) if ctx.get("tls_cert_trust_score") is not None else np.nan

    # --- FAMILLE 5 : COMPORTEMENT, REDIRECTIONS & CONTENU HTML/DOM (5 features) ---
    redirect_count = float(ctx["redirect_count"]) if ctx.get("redirect_count") is not None else np.nan
    has_cross_domain_redirect = float(ctx["has_cross_domain_redirect"]) if ctx.get("has_cross_domain_redirect") is not None else np.nan
    has_external_form_action = float(ctx["has_external_form_action"]) if ctx.get("has_external_form_action") is not None else np.nan
    external_resources_ratio = float(ctx["external_resources_ratio"]) if ctx.get("external_resources_ratio") is not None else np.nan
    dom_obfuscation_flags = float(ctx["dom_obfuscation_flags"]) if ctx.get("dom_obfuscation_flags") is not None else np.nan

    features = {
        # Famille 1
        "url_length": float(url_len),
        "hostname_length": float(host_len),
        "path_length": float(path_len),
        "query_length": float(query_len),
        "digit_ratio_url": round(digits_url / url_len, 4),
        "digit_ratio_hostname": round(digits_host / max(host_len, 1), 4),
        "special_char_ratio": round(special_chars / url_len, 4),
        "uppercase_ratio": round(upper_chars / url_len, 4),
        "vowel_consonant_ratio": round(vowel_consonant_ratio, 4),
        "entropy_url": round(ent_url, 4),
        "entropy_hostname": round(ent_host, 4),
        "longest_token_hostname": float(longest_token_host),
        "avg_token_length": round(avg_token_len, 4),
        "hex_encoding_count": float(hex_encoding_count),
        # Famille 2
        "num_dots": float(num_dots),
        "num_hyphens_hostname": float(num_hyphens_hostname),
        "num_underscores": float(num_underscores),
        "num_slashes": float(num_slashes),
        "num_query_params": float(num_query_params),
        "subdomain_depth": float(subdomain_depth),
        "subdomain_of_known_domain": float(subdomain_depth >= 1 and tranco_rank <= 5_000),
        "has_at_symbol": float(has_at_symbol),
        "has_double_slash_path": float(has_double_slash_path),
        "has_ip_address": float(has_ip),
        "has_non_standard_port": float(has_non_standard_port),
        # Famille 3
        "sensitive_words_count": float(sensitive_words_count),
        "brand_in_subdomain_or_path": float(brand_in_subdomain_or_path),
        "brand_left_of_domain": float(brand_left_of_domain),
        "brand_on_unknown_domain": float(brand_analysis.get("brand_on_unknown_domain", 0)),
        "min_brand_levenshtein_dist": float(min_brand_levenshtein_dist),
        "has_punycode_or_homograph": float(has_punycode_or_homograph),
        "is_suspicious_tld": float(is_suspicious_tld),
        "is_url_shortener": float(is_url_shortener),
        "is_free_hosting_or_tunnel": float(is_free_hosting_or_tunnel),
        "has_suspicious_file_ext": float(has_suspicious_file_ext),
        "nlp_char_ngram_score": nlp_char_ngram_score,
        # Famille 4
        "is_https": float(is_https),
        "domain_age_days": domain_age_days,
        "dns_valid_records": dns_valid_records,
        "tls_cert_trust_score": tls_cert_trust_score,
        "domain_in_top_tranco": float(is_top_tranco),
        "tranco_rank": float(tranco_rank),
        # Famille 5
        "redirect_count": redirect_count,
        "has_cross_domain_redirect": has_cross_domain_redirect,
        "has_external_form_action": has_external_form_action,
        "external_resources_ratio": external_resources_ratio,
        "dom_obfuscation_flags": dom_obfuscation_flags,
    }
    return features


# ============================================================================
# 5. DÉCOMPOSITION ANATOMIQUE ET SPATIALE DE L'URL (NIVEAU 2 XAI)
# ============================================================================

def decompose_url_anatomy(url: str) -> Dict[str, Any]:
    """
    Découpe l'URL en segments visuels annotés pour l'explicabilité spatiale (Niveau 2 XAI).
    Identifie précisément quel segment (Protocole, Sous-domaine, Domaine, TLD, Port, Chemin, Query)
    porte des anomalies et pourquoi.
    """
    raw_url, parsed = normalize_url_input(url)
    scheme = (parsed.scheme or "http").lower()
    netloc_raw = parsed.netloc or ""

    user_info = None
    if "@" in netloc_raw:
        user_info, real_host_port = netloc_raw.rsplit("@", 1)
    else:
        real_host_port = netloc_raw

    port = None
    if ":" in real_host_port and not real_host_port.endswith("]"):
        host_part, port_str = real_host_port.rsplit(":", 1)
        if port_str.isdigit():
            port = int(port_str)
            hostname = host_part.lower()
        else:
            hostname = real_host_port.lower()
    else:
        hostname = real_host_port.lower()

    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    subdomain, domain_label, tld = split_hostname_parts(hostname)
    registrable_domain = f"{domain_label}.{tld}" if tld else domain_label
    brand_info = analyze_brand_impersonation(subdomain, domain_label, tld, path, query)

    matched_sensitive_words = find_sensitive_words(raw_url)

    segments: List[Dict[str, Any]] = []

    # 1. Schéma / Protocole
    if scheme == "https":
        segments.append({
            "part": "Protocole",
            "value": f"{scheme}://",
            "risk": "safe",
            "reason": "Protocole chiffré HTTPS (attention : ne garantit pas à lui seul la légitimité du domaine).",
        })
    else:
        segments.append({
            "part": "Protocole",
            "value": f"{scheme}://",
            "risk": "high",
            "reason": "Protocole non chiffré (HTTP en clair) : critique si la page demande des identifiants.",
        })

    # 2. User-info (@ obfuscation)
    if user_info is not None:
        segments.append({
            "part": "Obfuscation @",
            "value": f"{user_info}@",
            "risk": "critical",
            "reason": "Présence d'un '@' dans l'autorité : tout ce qui précède '@' est ignoré par le navigateur pour tromper l'utilisateur.",
        })

    # 3. Sous-domaine
    if subdomain:
        sub_risk = "safe"
        sub_reasons = []
        if brand_info["impersonated_brand"] and brand_info["impersonated_brand"] in subdomain.lower():
            sub_risk = "critical"
            sub_reasons.append(f"Usurpation de la marque '{brand_info['impersonated_brand'].upper()}' dans le sous-domaine")
        if subdomain.count(".") >= 2:
            sub_risk = "high" if sub_risk != "critical" else "critical"
            sub_reasons.append(f"Empilement de sous-domaines ({subdomain.count('.') + 1} niveaux)")
        if subdomain.count("-") >= 2:
            sub_risk = "medium" if sub_risk == "safe" else sub_risk
            sub_reasons.append(f"Usage inhabituel de tirets ({subdomain.count('-')})")
        if not sub_reasons:
            sub_reasons.append("Sous-domaine standard.")
        segments.append({
            "part": "Sous-domaine",
            "value": f"{subdomain}.",
            "risk": sub_risk,
            "reason": " ; ".join(sub_reasons),
        })

    # 4. Domaine principal (ou IP)
    dom_risk = "safe"
    dom_reasons = []
    if is_ip_hostname(hostname):
        dom_risk = "critical"
        dom_reasons.append("Adresse IP brute utilisée à la place d'un nom de domaine enregistré")
    else:
        if "xn--" in domain_label or any(ord(c) > 127 for c in domain_label):
            dom_risk = "critical"
            dom_reasons.append("Domaine IDN / Punycode (attaque homographe potentielle)")
        if brand_info["typosquatted_brand"] and not brand_info["is_official_brand"]:
            dom_risk = "critical"
            dom_reasons.append(
                f"Typosquatting / Imitation détectée de la marque '{brand_info['typosquatted_brand'].upper()}' "
                f"(distance d'édition normalisée = {brand_info['min_brand_levenshtein_dist']:.2f})"
            )
        if registrable_domain in FREE_HOSTING_AND_TUNNELS or any(hostname.endswith("." + fh) for fh in FREE_HOSTING_AND_TUNNELS):
            dom_risk = "high" if dom_risk != "critical" else "critical"
            dom_reasons.append("Hébergeur gratuit / Tunnel dynamique fréquemment détourné")
        if registrable_domain in URL_SHORTENERS:
            dom_risk = "medium" if dom_risk == "safe" else dom_risk
            dom_reasons.append("Raccourcisseur d'URL masquant la destination finale")
        if domain_label.count("-") >= 2:
            dom_risk = "medium" if dom_risk == "safe" else dom_risk
            dom_reasons.append(f"Nom de domaine composé de multiples tirets ({domain_label.count('-')})")
        if shannon_entropy(domain_label) > 3.75 and len(domain_label) >= 12:
            dom_risk = "high" if dom_risk == "safe" else dom_risk
            dom_reasons.append(f"Entropie élevée ({shannon_entropy(domain_label):.2f} bits) suggérant un domaine généré aléatoirement (DGA)")
        if registrable_domain in TOP_TRANCO_DOMAINS and dom_risk == "safe":
            dom_reasons.append("Domaine officiel vérifié à forte réputation mondiale (Top Tranco).")
        elif not dom_reasons:
            dom_reasons.append("Domaine enregistré standard.")

    segments.append({
        "part": "Domaine",
        "value": domain_label,
        "risk": dom_risk,
        "reason": " ; ".join(dom_reasons),
    })

    # 5. Extension TLD
    if tld:
        if tld in SUSPICIOUS_TLDS:
            segments.append({
                "part": "TLD",
                "value": f".{tld}",
                "risk": "high",
                "reason": f"Extension '.{tld}' répertoriée à haut taux d'abus (faible coût / enregistrement massif).",
            })
        else:
            segments.append({
                "part": "TLD",
                "value": f".{tld}",
                "risk": "safe",
                "reason": f"Extension de premier niveau standard (.{tld}).",
            })

    # 6. Port
    if port is not None:
        if port not in (80, 443):
            segments.append({
                "part": "Port",
                "value": f":{port}",
                "risk": "high",
                "reason": f"Port réseau non-standard ({port}) inhabituel pour un service web légitime.",
            })
        else:
            segments.append({
                "part": "Port",
                "value": f":{port}",
                "risk": "safe",
                "reason": f"Port web standard ({port}).",
            })

    # 7. Chemin (Path)
    if path and path != "/":
        path_risk = "safe"
        path_reasons = []
        if brand_info["impersonated_brand"] and brand_info["impersonated_brand"] in path.lower():
            path_risk = "critical"
            path_reasons.append(f"Mention de la marque '{brand_info['impersonated_brand'].upper()}' dans le chemin d'un domaine tiers")
        path_sens = find_sensitive_words(path)
        if path_sens:
            path_risk = "medium" if path_risk == "safe" else path_risk
            path_reasons.append(f"Mots-clés sensibles détectés ({', '.join(path_sens[:4])})")
        if "//" in path:
            path_risk = "high" if path_risk != "critical" else "critical"
            path_reasons.append("Double slash '//' dans le chemin (redirection ouverte potentielle)")
        if any(path.lower().endswith(ext) for ext in (".exe", ".apk", ".scr", ".zip", ".rar", ".php")):
            path_risk = "high" if path_risk == "safe" else path_risk
            path_reasons.append("Extension de script ou exécutable sensible dans le chemin")
        if path.count("/") >= 5:
            path_risk = "medium" if path_risk == "safe" else path_risk
            path_reasons.append(f"Arborescence profonde ({path.count('/')} niveaux, typique d'un CMS compromis)")
        if not path_reasons:
            path_reasons.append("Chemin d'accès standard.")
        segments.append({
            "part": "Chemin (Path)",
            "value": path,
            "risk": path_risk,
            "reason": " ; ".join(path_reasons),
        })

    # 8. Requête (Query String)
    if query:
        q_risk = "safe"
        q_reasons = []
        q_decoded = unquote(query).lower()
        if "http://" in q_decoded or "https://" in q_decoded or "//" in q_decoded:
            q_risk = "critical"
            q_reasons.append("URL de redirection imbriquée dans les paramètres (Open Redirect)")
        if "@" in q_decoded:
            q_risk = "high" if q_risk != "critical" else "critical"
            q_reasons.append("Adresse email cible passée en paramètre pour pré-remplir la mire de phishing")
        if len(query) > 80:
            q_risk = "medium" if q_risk == "safe" else q_risk
            q_reasons.append(f"Chaîne de paramètres longue ({len(query)} car.) / Jeton encodé")
        if not q_reasons:
            q_reasons.append("Paramètres de requête standards.")
        segments.append({
            "part": "Requête (Query)",
            "value": f"?{query}",
            "risk": q_risk,
            "reason": " ; ".join(q_reasons),
        })

    # 9. Fragment
    if fragment:
        segments.append({
            "part": "Fragment",
            "value": f"#{fragment}",
            "risk": "medium" if ("@" in fragment or len(fragment) > 30) else "safe",
            "reason": "Ancre / Fragment côté client (parfois utilisé pour cacher l'email de la victime aux serveurs proxy).",
        })

    return {
        "normalized_url": raw_url,
        "scheme": scheme,
        "hostname": hostname,
        "subdomain": subdomain,
        "domain_label": domain_label,
        "tld": tld,
        "registrable_domain": registrable_domain,
        "port": port,
        "path": path,
        "query": query,
        "fragment": fragment,
        "brand_analysis": brand_info,
        "matched_sensitive_words": matched_sensitive_words,
        "segments": segments,
    }
