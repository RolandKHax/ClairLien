#!/usr/bin/env python3
"""Construction du corpus ClairLien v4 — données réelles, biais corrigés.

Ce script remplace la fabrication de liens légitimes par une collecte réelle
(scripts/collect_real_legit.py) et corrige trois défauts de la version 3 :

  1. Sous-domaines. En v3, les liens légitimes étaient `domaine.tld` + un chemin
     inventé : 6 % de sous-domaines contre 50 % côté phishing. Le modèle en
     concluait « sous-domaine = piège », ce qui condamnait classroom.google.com.
     Ici les URL légitimes sont réelles, donc leurs sous-domaines le sont aussi.

  2. Marque en position d'autorité. `paypal.com.secure-xyz.tld` et
     `paypal.com/fr/…` contiennent tous deux « paypal.com ». La différence est
     que le premier place le domaine enregistré SOUS la marque. Les deux
     familles sont désormais construites symétriquement (voir --authority).

  3. Chemins générés. Le phishing réel de Phishing.Database traîne des chemins
     de compromission (/wp-content/, .php, /login/index.php). Les URL légitimes
     réelles ont, elles, des chemins propres. On ajoute donc des négatifs durs
     dont les chemins sont aussi « laids » que ceux du phishing.

Usage :
    python3 scripts/build_corpus_v4.py            # construit et écrit les splits
    python3 scripts/build_corpus_v4.py --report   # affiche seulement l'audit
"""
from __future__ import annotations

import argparse
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
SPLITS = DATA / "splits"
SEED = 42

DYN_COLS = ["domain_age_days", "dns_valid_records", "tls_cert_trust_score",
            "redirect_count", "has_cross_domain_redirect", "has_external_form_action",
            "external_resources_ratio", "dom_obfuscation_flags"]

# ---------------------------------------------------------------------------
#  Marques : celles de l'outil, plus les grands noms que la collecte rencontre
# ---------------------------------------------------------------------------
BRANDS = [
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "linkedin", "dropbox", "adobe", "office365",
    "outlook", "github", "gitlab", "steam", "binance", "coinbase", "dhl",
    "fedex", "chronopost", "laposte", "impots", "ameli", "cpam", "orange",
    "sfr", "bouygues", "attijariwafa", "cih", "banquepopulaire", "bmce",
    "bp", "maroc", "inwi", "royalairmaroc", "overleaf", "classroom",
    "arena", "notion", "slack", "zoom", "trello", "canva", "spotify",
]

OFFICIAL_DOMAINS = {
    "paypal": ["paypal.com"], "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "office.com", "live.com"],
    "google": ["google.com", "gmail.com"], "amazon": ["amazon.fr", "amazon.com"],
    "netflix": ["netflix.com"], "facebook": ["facebook.com"], "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"], "dropbox": ["dropbox.com"], "adobe": ["adobe.com"],
    "github": ["github.com"], "overleaf": ["overleaf.com"],
    "classroom": ["classroom.google.com"], "arena": ["arena.ai"],
    "attijariwafa": ["attijariwafa.com"], "cih": ["cihbank.ma"],
    "bmce": ["bmcebank.ma"], "bp": ["bp.ma"], "bankofafrica": ["bankofafrica.ma"],
    "inwi": ["inwi.ma"], "orange": ["orange.ma"], "iam": ["iam.ma"],
    "anapec": ["anapec.org"], "maroc": ["maroc.ma"], "men": ["men.gov.ma"],
    "royalairmaroc": ["royalairmaroc.com"], "ameli": ["ameli.fr"],
    "impots": ["impots.gouv.fr"], "laposte": ["laposte.fr"], "dhl": ["dhl.com"],
    "binance": ["binance.com"], "coinbase": ["coinbase.com"], "steam": ["steampowered.com"],
    "spotify": ["spotify.com"], "notion": ["notion.so"], "slack": ["slack.com"],
    "zoom": ["zoom.us"], "canva": ["canva.com"], "figma": ["figma.com"],
    "coursera": ["coursera.org"], "openclassrooms": ["openclassrooms.com"],
    "wikipedia": ["wikipedia.org"], "github.io": ["github.io"],
}

TLD_BAD = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "click", "rest",
           "cyou", "icu", "shop", "link", "online", "site", "website", "space"]

WORDS = ["secure", "verify", "account", "login", "signin", "update", "confirm",
         "session", "auth", "portal", "support", "service", "billing", "invoice",
         "recovery", "unlock", "alert", "notice", "official", "help", "center"]


def log(msg: str) -> None:
    print(f"[corpus] {msg}", flush=True)


def hostname_of(url: str) -> str:
    try:
        return (urlparse(url).netloc or "").split(":")[0].lower()
    except Exception:
        return ""


def _first_label(url: str) -> str:
    host = hostname_of(url)
    return host.split(".")[0] if host else ""


def registrable(host: str) -> str:
    """Domaine enregistré approximatif (suffisant : on ne construit pas un PSL)."""
    parts = [p for p in host.split(".") if p]
    multi = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"}
    if len(parts) >= 3 and parts[-2] in multi and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# ---------------------------------------------------------------------------
#  1. Légitimes réelles
# ---------------------------------------------------------------------------
def load_real_legit() -> pd.DataFrame:
    files = [DATA / "real_legit_urls.csv", DATA / "real_legit_urls_b.csv",
             DATA / "real_legit_urls_top.csv", DATA / "real_legit_urls_ma.csv"]
    frames = []
    for f in files:
        if f.exists():
            d = pd.read_csv(f)
            frames.append(d[["url", "domain"]])
            log(f"{f.name} : {len(d):,} URL")
    if not frames:
        sys.exit("Aucune collecte trouvée : lancer scripts/collect_real_legit.py d'abord.")
    df = pd.concat(frames, ignore_index=True).drop_duplicates(subset=["url"])
    df["label"] = 0
    df["category"] = "legit_real"
    df["source"] = "real_sitemap_collect"
    return df


def long_tail_variants(real: pd.DataFrame, n: int, rng: random.Random,
                       path_shapes: list[str]) -> list[dict]:
    """Négatifs durs : le cas réellement difficile.

    Un site légitime absent de Tranco (PME, école, association) possède
    exactement les gènes d'un site piégé : domaine inconnu, chemin banal,
    parfois un sous-domaine. Sans ces exemples, le modèle apprend
    « pas dans le classement = piège », ce qui condamne toute la longue traîne
    du web — dont les sites locaux.
    """
    rows = []
    doms = real.domain.drop_duplicates().tolist()
    racines = ["capital", "group", "bank", "bourse", "marches", "finance", "conseil",
               "sante", "education", "emploi", "formation", "immobilier", "agence",
               "portail", "service", "region", "ville", "chambre", "ordre", "federation"]
    for _ in range(n):
        if rng.random() < 0.45 and len(doms) > 0:
            # domaine composé : deux mots collés, comme la plupart des sites réels
            base = rng.choice(doms).split(".")[0]
            suffixe = "_".join(rng.sample(racines, 2))
            d = f"{base}{suffixe[:12]}.{rng.choice(['ma', 'com', 'org', 'ac.ma', 'gov.ma'])}"
        else:
            d = rng.choice(doms)
        path = rng.choice(path_shapes)
        host = d
        r = rng.random()
        if r < 0.35:
            host = f"www.{d}"
        elif r < 0.5:
            host = f"{rng.choice(['www', 'site', 'portail', 'espace'])}.{d}"
        rows.append({"url": f"https://{host}{path}", "domain": d, "label": 0,
                     "category": "legit_long_tail", "source": "hard_negative_synthetic"})
    return rows


def unknown_real_variants(real_all: pd.DataFrame, n: int, rng: random.Random,
                          exclude_hosts: set[str]) -> list[dict]:
    """Négatifs durs : de **vraies** URL de sites absents des deux classements.

    65 326 des 87 030 adresses collectées appartiennent à des hôtes que ni
    Tranco ni Majestic ne classent (PME, écoles, sous-domaines techniques).
    Ce sont exactement les liens que l'outil reçoit en usage réel et que le
    modèle condamnait : sans eux à l'entraînement, « inconnu du classement »
    devient une règle, et tout le web de longue traîne passe pour piégé.

    La moitié du lot est faite de pages d'accueil (`https://site.ma/`), l'autre
    de pages profondes réellement collectées. Sans cette moitié, les seules
    adresses inconnues légitimes du corpus ont des chemins longs et des
    sous-domaines, et l'arbre se rabat sur « hôte court + chemin court =
    piège » — ce qui condamne précisément la page d'accueil d'une banque ou
    d'une école absente des classements.
    """
    sys.path.insert(0, str(ROOT))
    from src.feature_extractor import reputation_rank_of

    candidats = real_all[~real_all.url.map(hostname_of).isin(exclude_hosts)].copy()
    if candidats.empty:
        return []
    rangs = {h: reputation_rank_of(h) for h in candidats.url.map(hostname_of).unique()}
    inconnus = {h for h, r in rangs.items() if r >= 1_500_000}
    log(f"  hôtes réels sans rang exploitable : {len(inconnus):,}")
    candidats = candidats[candidats.url.map(hostname_of).isin(inconnus)]

    n_racines = n // 2
    # --- pages d'accueil de sites inconnus (forme la plus banale) -----------
    hotes = sorted({hostname_of(u) for u in candidats.url})
    rng.shuffle(hotes)
    racines = []
    for h in hotes[:n_racines]:
        forme = rng.random()
        if forme < 0.18 and not h.startswith("www."):
            h = "www." + h
        racines.append(f"https://{h}/")

    # --- pages profondes réellement collectées, plafonnées par hôte ---------
    par_hote: dict[str, int] = {}
    profondes: list[str] = []
    for row in candidats.sample(frac=1.0, random_state=SEED).itertuples():
        h = hostname_of(row.url)
        if par_hote.get(h, 0) >= 4:
            continue
        if row.url.rstrip("/") == f"https://{h}":
            continue
        par_hote[h] = par_hote.get(h, 0) + 1
        profondes.append(row.url)
        if len(profondes) >= n - len(racines):
            break

    # Sans protocole, la page d'accueil d'une PME est aussi souvent en http :
    # 24 % du phishing observé est en http contre 0,8 % de la collecte.
    for i in range(0, len(racines), 3):
        if rng.random() < 0.7:
            racines[i] = racines[i].replace("https://", "http://", 1)

    urls = racines + profondes
    log(f"  {len(urls):,} URL réelles de domaines inconnus "
        f"({len(racines):,} accueils, {len(profondes):,} pages profondes, "
        f"{len(hotes[:n_racines]) + len(par_hote):,} hôtes)")
    return [{"url": u, "domain": hostname_of(u), "label": 0,
             "category": "legit_unknown_real", "source": "real_sitemap_collect"}
            for u in urls]


def unknown_apex_variants(n: int, rng: random.Random) -> list[dict]:
    """Négatifs durs : domaines autonomes inconnus, chemins courts.

    La collecte réelle ne rapporte presque jamais l'adresse d'accueil d'une PME
    ou d'une école : les robots.txt ne la listent pas. Résultat mesuré : parmi
    les adresses inconnues de Tranco et de Majestic du corpus, 78 % des
    légitimes portent un sous-domaine, contre 9 % des pages piégées. L'arbre
    en tire une règle — « hôte court et chemin court = piège » — qui condamne
    la page d'accueil de la Banque Al-Maghrib, celle de l'ENSA ou celle d'un
    artisan. Ces exemples sont donc construits, et signalés comme tels
    (`hard_negative_synthetic`) : ce sont des formes, pas des sites visités.
    """
    lieux = ["atlas", "anfa", "tadla", "souss", "doukkala", "gharb", "rif", "haouz",
             "saiss", "zaer", "ouarzazate", "taza", "oujda", "safi", "eljadida",
             "khouribga", "beni", "mellal", "azrou", "ifrane", "chefchaouen",
             "tetouan", "larache", "kenitra", "nador", "dakhla", "laayoune",
             "guelmim", "taroudant", "agadir", "essaouira", "youssoufia", "meknes",
             "tanger", "khenifra", "berkane", "sala", "benslimane", "sidi"]
    metiers = ["transports", "travaux", "agro", "textile", "plastique", "metal",
               "peche", "agricole", "medical", "edition", "conseil", "ingenierie",
               "logistique", "distribution", "commerce", "maintenance", "energie",
               "solaire", "batiment", "immobilier", "assurance", "formation",
               "centre", "institut", "groupe", "societe", "cooperative", "atelier"]
    chemins = ["/", "/fr/", "/fr", "/contact", "/a-propos", "/index.php",
               "/fr/accueil", "/nos-services"]
    tlds = ["ma", "com", "ma", "org", "ma", "net", "coop.ma", "asso.ma"]
    rows = []
    for _ in range(n):
        forme = rng.random()
        if forme < 0.40:
            # nom très court, sans sous-domaine : maroc.ma, gov.ma, ensa.ma
            base = rng.choice(lieux)
        elif forme < 0.62:
            base = f"{rng.choice(lieux)}{rng.choice(metiers)}"
        elif forme < 0.84:
            base = f"{rng.choice(lieux)}-{rng.choice(metiers)}"
        else:
            base = rng.choice(metiers)
        d = f"{base}.{rng.choice(tlds)}"
        host = f"www.{d}" if rng.random() < 0.55 else d
        # Une partie de ces sites n'a jamais migré en https : c'est la réalité
        # des petites structures, et le modèle ne doit pas lire « http = piège ».
        scheme = "http" if rng.random() < 0.35 else "https"
        rows.append({"url": f"{scheme}://{host}{rng.choice(chemins)}", "domain": d,
                     "label": 0, "category": "legit_unknown_apex",
                     "source": "hard_negative_synthetic"})
    return rows



def unknown_deep_path_variants(real_all: pd.DataFrame, n: int, rng: random.Random,
                               exclude_hosts: set[str]) -> list[dict]:
    """Négatifs durs : domaine inconnu **et** chemin profond, comme un vrai site.

    Dernier raccourci restant, mesuré sur le terrain : un site inconnu dont la
    page est profonde (`/fr/marches/actions`, `/actualite/economie/article12345`)
    était traité comme une page de phishing, parce que les seules adresses
    profondes d'hôtes inconnus du corpus venaient de la collecte — souvent des
    sous-domaines techniques — et que les accueils construits, eux, étaient
    courts. Or une école, une banque ou un journal non classés ont des chemins
    longs. On construit donc ces formes, sur des hôtes réels non classés.
    """
    sys.path.insert(0, str(ROOT))
    from src.feature_extractor import reputation_rank_of

    hotes = [h for h in {hostname_of(u) for u in real_all.url} - exclude_hosts
             if reputation_rank_of(h) >= 1_500_000]
    if not hotes:
        return []
    sections = ["actualites", "actualite", "marches", "actions", "nos-services",
                "a-propos", "equipe", "formations", "admission", "recherche",
                "publications", "dossiers", "communiques", "produits", "catalogue",
                "references", "realisations", "contact", "fr", "blog"]
    feuilles = ["1234", "article12345", "detail", "presentation", "index",
                "consultation", "2025", "03", "resultats", "programme"]
    rows = []
    for _ in range(n):
        h = rng.choice(hotes)
        forme = rng.random()
        if forme < 0.45:
            chemin = f"/{rng.choice(sections)}/{rng.choice(sections)}/{rng.choice(feuilles)}.html"
        elif forme < 0.75:
            chemin = f"/fr/{rng.choice(sections)}/{rng.choice(feuilles)}"
        else:
            chemin = f"/{rng.choice(sections)}/{rng.choice(feuilles)}/{rng.choice(sections)}"
        rows.append({"url": f"https://{h}{chemin}", "domain": h, "label": 0,
                     "category": "legit_unknown_deep", "source": "hard_negative_synthetic"})
    return rows



def dirty_path_variants(real: pd.DataFrame, n: int, rng: random.Random,
                        phish_paths: list[str]) -> list[dict]:
    """Négatifs durs : vrais domaines, chemins aussi « laids » que le phishing.

    Sans eux, le modèle apprend « chemin propre = légitime ». On accole aux
    domaines réels des chemins de compromission observés dans Phishing.Database :
    la seule différence qui reste avec le vrai phishing est alors le domaine.
    """
    rows = []
    doms = real.domain.drop_duplicates().tolist()
    for _ in range(n):
        d = rng.choice(doms)
        path = rng.choice(phish_paths)
        # on reste sur l'apex ou www : ce sont les chemins qu'on veut rendre
        # « laids », pas la profondeur d'hôte
        host = d if rng.random() > 0.5 else f"www.{d}"
        rows.append({"url": f"https://{host}{path}", "domain": d, "label": 0,
                     "category": "legit_dirty_path", "source": "hard_negative_synthetic"})
    return rows


# ---------------------------------------------------------------------------
#  2. Phishing réel
# ---------------------------------------------------------------------------
def load_phishing(n: int, rng: random.Random) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(phishing réel, ensemble de test aveugle) — hostnames disjoints."""
    raw = (DATA / "raw" / "phishing_db_sample.txt").read_text(encoding="utf-8").split()
    urls = [u for u in raw if u.startswith(("http://", "https://"))]
    urls = list(dict.fromkeys(urls))
    rng.shuffle(urls)

    ext = urls[:500]
    pool = urls[500:]
    ext_hosts = {hostname_of(u) for u in ext}
    pool = [u for u in pool if hostname_of(u) not in ext_hosts][:n]

    def frame(lst, cat, src):
        return pd.DataFrame({"url": lst, "label": 1, "category": cat, "source": src,
                             "domain": [hostname_of(u) for u in lst]})

    return frame(pool, "phish_real", "phishing_database"), frame(ext, "external_blind_test", "phishing_database")


def phish_paths_from(phish: pd.DataFrame) -> list[str]:
    paths = Counter()
    for u in phish.url:
        p = urlparse(u).path or "/"
        # on garde la forme du chemin, pas son contenu
        shape = re.sub(r"[a-z0-9]+", "x", p.lower())[:60]
        paths[shape] += 1
    return [p for p, _ in paths.most_common(60) if p]


# ---------------------------------------------------------------------------
#  3. Familles fabriquées (volontairement symétriques avec le réel)
# ---------------------------------------------------------------------------
def phish_apex_forms(phish: pd.DataFrame, n: int, rng: random.Random) -> list[dict]:
    """Formes piégées à chemin nu, majoritaires dans la base réelle.

    26 % des pages piégées observées n'ont aucun chemin, 36 % un chemin de
    moins de huit caractères. Les formes observées sont surtout des hôtes
    générés (`hzetjx.com`, `usps.uspostq.us`), que le corpus contient déjà,
    mais en proportion insuffisante face aux 2\,000 accueils légitimes de
    domaines inconnus. ``domaine court + racine`` ne doit pas, à lui seul,
    faire pencher d'un côté : on complète donc le côté piégé avec des formes
    construites, étiquetées comme telles.
    """
    rows = []
    for u in phish.sample(n=min(n, len(phish)), random_state=SEED).url:
        p = urlparse(u if "://" in u else "http://" + u)
        if not p.hostname:
            continue
        scheme = p.scheme or "http"
        rows.append({"url": f"{scheme}://{p.hostname}/", "domain": p.hostname,
                     "label": 1, "category": "phish_apex_form",
                     "source": "phishing_database"})
    return rows


def make_families(real: pd.DataFrame, n_each: int, rng: random.Random) -> pd.DataFrame:
    rows: list[dict] = []
    doms = real.domain.drop_duplicates().tolist()

    def add(url: str, cat: str):
        rows.append({"url": url, "domain": hostname_of(url), "label": 1,
                     "category": cat, "source": "generated_v4"})

    for _ in range(n_each):
        brand = rng.choice(BRANDS)
        word = rng.choice(WORDS)
        # (a) marque en sous-domaine d'un domaine tiers
        add(f"https://{brand}.{word}-{rng.randint(100, 9999)}.{rng.choice(TLD_BAD)}/login", "phish_brand_subdomain")
        # (b) marque dans le chemin d'un domaine tiers
        add(f"https://{word}-{rng.randint(10, 99)}.{rng.choice(TLD_BAD)}/{brand}/verify", "phish_brand_path")
        # (c) le nom de domaine officiel recopié à gauche d'un domaine inconnu
        tld_officiel = rng.choice(["com", "fr", "ma", "net"])
        add(f"https://{brand}.{tld_officiel}.{word}-{rng.randint(100, 999)}.{rng.choice(TLD_BAD)}/", "phish_authority")
        add(f"https://{brand}-{word}.{rng.choice(TLD_BAD)}/{rng.choice(WORDS)}/{rng.choice(WORDS)}", "phish_brand_combo")
        # (d) typosquat
        i = rng.randrange(len(brand) - 1)
        typo = brand[:i] + brand[i + 1] if rng.random() > 0.5 else brand[:i] + "1" + brand[i + 2:]
        add(f"https://{typo}-{word}.{rng.choice(TLD_BAD)}/", "phish_typosquat")
        # (e) IP nue avec port
        add(f"http://{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}:{rng.choice([8080, 8443, 9000])}/{brand}/login.php", "phish_raw_ip")
        # (f) tunnel / hébergement gratuit
        sub = rng.choice(["ngrok-free.app", "trycloudflare.com", "gitbook.io", "web.app", "pages.dev"])
        add(f"https://{word}-{brand}-{rng.randint(1000, 9999)}.{sub}/login", "phish_tunnel")
        # (g) identifiant opaque (le piège du ratio de chiffres)
        add(f"https://{brand}-{word}.{rng.choice(TLD_BAD)}/s/{rng.getrandbits(80):020x}", "phish_opaque_id")
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
#  4. Assemblage
# ---------------------------------------------------------------------------
def build(n_real: int, n_phish: int, n_family: int, n_dirty: int,
          n_unknown: int = 7000) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    rng = random.Random(SEED)

    # Les domaines du jeu terrain ne doivent jamais entrer à l'entraînement,
    # sinon la mesure serait complaisante.
    field_hosts: set[str] = set()
    for fname in ("field_test.csv", "field_test_v2.csv"):
        fpath = DATA / fname
        if fpath.exists():
            field_hosts |= {hostname_of(u) for u in pd.read_csv(fpath).url}
        log(f"jeux terrain : {len(field_hosts)} hôtes exclus de l'entraînement")

    real = load_real_legit()
    if field_hosts:
        real = real[~real.url.map(hostname_of).isin(field_hosts)]
    # Tirage stratifié : l'utilisateur colle surtout des liens de service
    # (mail, drive, cours, documentation) — c'est-à-dire des sous-domaines.
    # Sans ce rééquilibrage, le corpus reste à 17 % de sous-domaines côté
    # légitime contre 55 % côté phishing, et le modèle garde le raccourci.
    real["has_sub"] = real.url.map(lambda u: bool(_first_label(u) not in ("www", "")))
    n_sub = min(int(n_real * 0.5), int(real.has_sub.sum()))
    n_apex = n_real - n_sub
    pick_sub = real[real.has_sub].sample(n=n_sub, random_state=SEED)
    rest_apex = real[~real.has_sub]
    pick_apex = rest_apex.sample(n=min(n_apex, len(rest_apex)), random_state=SEED)
    real = pd.concat([pick_sub, pick_apex]).drop_duplicates(subset=["url"]).reset_index(drop=True)

    # Les 400 plus grands domaines du web doivent être représentés avec leurs
    # sous-domaines : sans eux, « sous-domaine » reste associé au seul phishing.
    sys.path.insert(0, str(ROOT))
    from src.feature_extractor import reputation_rank_of
    real["rang"] = real.domain.map(reputation_rank_of)
    top = load_real_legit()
    top["rang"] = top.domain.map(reputation_rank_of)
    top = top[top.rang <= 1_000]
    top["profond"] = top.url.map(lambda u: urlparse(u).path.count("/") >= 2)
    top["sous_dom"] = top.url.map(lambda u: bool(_first_label(u) not in ("www", "")))
    # on garde les formes qui comptent : sous-domaine réel ou chemin profond
    top = top[top.profond | top.sous_dom].drop_duplicates(subset=["url"])
    GEOANTS = ("google.com", "microsoft.com", "apple.com", "amazon.", "github.com",
               "office.com", "live.com", "dropbox.com", "linkedin.com", "netflix.com",
               "facebook.com", "instagram.com", "whatsapp.com", "youtube.com", "adobe.com")
    top["geant"] = top.domain.map(lambda d: any(g in d for g in GEOANTS))
    geants = top[top.geant]
    autres = top[~top.geant]
    n_geants = min(len(geants), 8_000)
    top = pd.concat([geants.sample(n=n_geants, random_state=SEED),
                     autres.sample(n=min(len(autres), max(0, 9_000 - n_geants)),
                                   random_state=SEED)])
    n_top = min(len(top), 9_000)
    top = top.sample(n=n_top, random_state=SEED)
    real = pd.concat([real, top]).drop_duplicates(subset=["url"]).reset_index(drop=True)
    log(f"  dont {len(top):,} URL de sous-domaine sur les 1 000 premiers domaines mondiaux")
    log(f"légitimes réelles retenues : {len(real):,} "
        f"({real.has_sub.sum():,} avec sous-domaine)")

    phish, ext_phish = load_phishing(n_phish, rng)
    # même page, protocole réel : le phishing observé est à 24 % en http, et
    # priver la branche piégée de cette forme la rendrait détectable par le
    # seul préfixe https:// — un raccourci qui ne tient pas en production.
    phish_http = []
    for u in phish[phish.url.str.startswith("https://")].sample(frac=0.24, random_state=SEED).url:
        phish_http.append({"url": u.replace("https://", "http://", 1), "domain": hostname_of(u),
                           "label": 1, "category": "phish_real_http", "source": "phishing_database"})
    log(f"phishing réel en http : {len(phish_http):,}")
    apex_phish = phish_apex_forms(phish, 1500, rng)
    log(f"formes piégées à chemin nu : {len(apex_phish):,}")
    log(f"phishing réel : {len(phish):,} (test aveugle : {len(ext_phish):,})")

    # --- sites officiels de marques, en volume suffisant --------------------
    # Sans eux, « marque connue mais absente de Tranco » ressemble à un piège.
    brand_official = []
    collected = DATA / "brand_official_urls.csv"
    if collected.exists():
        bd = pd.read_csv(collected)
        brand_official += [{"url": u, "domain": hostname_of(u), "label": 0,
                            "category": "legit_brand_official", "source": "real_sitemap_collect"}
                           for u in bd.url]
        log(f"sites officiels collectés : {len(brand_official):,}")
    official_paths = ["/", "/fr/", "/login", "/fr/particuliers", "/fr/comptes",
                      "/particuliers/comptes-bancaires", "/fr/entreprise",
                      "/se-connecter", "/fr/aide", "/fr/contact", "/actualites"]
    for brand, domains in OFFICIAL_DOMAINS.items():
        for dom in domains:
            n_paths = rng.randint(3, 12)
            for _ in range(n_paths):
                pth = rng.choice(official_paths)
                host = dom if rng.random() > 0.6 else f"www.{dom}"
                brand_official.append({"url": f"https://{host}{pth}", "domain": dom,
                                       "label": 0, "category": "legit_brand_official",
                                       "source": "hard_negative_synthetic"})
    log(f"sites officiels de marques : {len(brand_official):,} URL")

    # --- formes des géants du web, synthétiques mais honnêtes --------------
    # Les sitemaps de Google, Microsoft ou AWS ne sont pas accessibles : leurs
    # URL réelles (drive.google.com/drive/folders/<id>) ne peuvent pas être
    # collectées. On reproduit donc leur FORME à partir de leurs vrais domaines,
    # ce qui suffit pour apprendre que sous-domaine + chemin profond + identifiant
    # n'est pas un signal de fraude. Catégorie tracée comme synthétique.
    giant_rows = []
    # Sous-domaines réellement utilisés par les grands services. « web »,
    # « m » et « fr » manquaient : les vraies adresses `web.whatsapp.com` ou
    # `m.facebook.com` n'avaient aucun équivalent légitime dans le corpus,
    # et la lecture lexicale les trouvait donc suspectes par construction.
    SUBDOMAINS = ["drive", "mail", "docs", "calendar", "meet", "photos", "console",
                  "learn", "support", "api", "developer", "admin", "account", "my",
                  "portal", "status", "help", "community", "cloud", "play",
                  "web", "m", "mobile", "fr", "www", "business", "ads", "shop"]
    SEGMENTS = ["d", "u", "c", "file", "folder", "view", "edit", "watch", "search",
                "settings", "profile", "inbox", "home", "workspace", "project"]
    for brand, domains in OFFICIAL_DOMAINS.items():
        for dom in domains:
            for _ in range(rng.randint(18, 42)):
                host = f"{rng.choice(SUBDOMAINS)}.{dom}" if rng.random() > 0.25 else dom
                depth = rng.randint(1, 4)
                path = "/" + "/".join(rng.choice(SEGMENTS) for _ in range(depth))
                r = rng.random()
                if r > 0.6:
                    path += "/" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                                          for _ in range(rng.randint(16, 33)))
                elif r > 0.4:
                    path += f"?id={rng.randint(10**6, 10**12)}&hl=fr"
                elif r > 0.3:
                    path += "/" + "".join(rng.choice("ABCDEFGHIJKLMNOP0123456789")
                                          for _ in range(rng.randint(12, 26)))
                giant_rows.append({"url": f"https://{host}{path}", "domain": dom, "label": 0,
                                   "category": "legit_giant_shape", "source": "hard_negative_synthetic"})
    log(f"formes des géants du web : {len(giant_rows):,} URL (synthétiques, tracées)")

    # de vraies adresses de sites inconnus des deux classements
    real_all = load_real_legit()
    unk = pd.DataFrame(unknown_real_variants(real_all, n_unknown, rng, field_hosts))
    log(f"URL réelles de domaines inconnus : {len(unk):,}")
    apex = pd.DataFrame(unknown_apex_variants(n_unknown // 2, rng))
    log(f"domaines autonomes inconnus (construits) : {len(apex):,}")
    deep = pd.DataFrame(unknown_deep_path_variants(real_all, n_unknown // 2, rng, field_hosts))
    log(f"domaines inconnus à chemin profond (construits) : {len(deep):,}")

    fam = make_families(real, n_family, rng)
    dirty = pd.DataFrame(dirty_path_variants(real, n_dirty, rng, phish_paths_from(phish)))
    # chemins de site ordinaire, pour la longue traîne
    tail_paths = ["/", "/contact", "/a-propos", "/fr/accueil", "/index.php",
                  "/?page_id=12", "/fr/nos-services", "/actualites/2025/03/12/article",
                  "/wp-content/uploads/2024/05/rapport.pdf", "/index.html"]
    tail = pd.DataFrame(long_tail_variants(real, n_dirty, rng, tail_paths))
    log(f"familles fabriquées : {len(fam):,} · chemins laids : {len(dirty):,} · "
        f"longue traîne : {len(tail):,}")

    legit = pd.concat([real[["url", "domain", "label", "category", "source"]],
                       dirty[["url", "domain", "label", "category", "source"]],
                       tail[["url", "domain", "label", "category", "source"]],
                       unk[["url", "domain", "label", "category", "source"]],
                       apex[["url", "domain", "label", "category", "source"]],
                       deep[["url", "domain", "label", "category", "source"]],
                       pd.DataFrame(brand_official),
                       pd.DataFrame(giant_rows)], ignore_index=True)
    phish = pd.concat([phish[["url", "domain", "label", "category", "source"]],
                       pd.DataFrame(phish_http),
                       pd.DataFrame(apex_phish)], ignore_index=True)

    # --- découpage groupé par hostname --------------------------------------
    ext_hosts = set(ext_phish.domain)
    legit = legit[~legit.url.map(hostname_of).isin(ext_hosts)].drop_duplicates(subset=["url"])
    phish = phish[~phish.url.map(hostname_of).isin(ext_hosts)].drop_duplicates(subset=["url"])

    hosts = sorted(set(legit.url.map(hostname_of)) | set(phish.url.map(hostname_of)))
    rng.shuffle(hosts)
    val_hosts = set(hosts[: int(len(hosts) * 0.2)])

    def split(df):
        is_val = df.url.map(hostname_of).isin(val_hosts)
        return df[~is_val].copy(), df[is_val].copy()

    l_tr, l_va = split(legit)
    p_tr, p_va = split(phish)

    # test aveugle : 500 phishing réels jamais vus + 500 légitimes réelles
    # prises dans les domaines de validation (donc jamais vues à l'entraînement)
    ext_legit = l_va.sample(n=min(500, len(l_va)), random_state=SEED + 1)[["url", "domain", "label", "category", "source"]]
    ext = pd.concat([ext_phish[["url", "domain", "label", "category", "source"]], ext_legit],
                    ignore_index=True)
    # purge : aucun hôte du test ne doit subsister ailleurs (les négatifs durs
    # réutilisent des domaines réels, ils retombaient donc dans le test)
    ext_host_set = set(ext.url.map(hostname_of))
    l_va = l_va[~l_va.url.map(hostname_of).isin(ext_host_set)]
    l_tr = l_tr[~l_tr.url.map(hostname_of).isin(ext_host_set)]

    def finalize(df: pd.DataFrame) -> pd.DataFrame:
        df = df.copy()
        df["hostname"] = df.url.map(hostname_of)
        for c in DYN_COLS:
            df[c] = float("nan")
        return df[["hostname", "url", "label", "category", "source"] + DYN_COLS]

    train = finalize(pd.concat([l_tr, p_tr], ignore_index=True))
    val = finalize(pd.concat([l_va, p_va], ignore_index=True))
    ext = finalize(ext)

    # --- contrôles ----------------------------------------------------------
    ext_hosts = set(ext.hostname)
    train = train[~train.hostname.isin(ext_hosts)].copy()
    val = val[~val.hostname.isin(ext_hosts)].copy()
    for a, b, nom in ((train, val, "train/val"), (train, ext, "train/test"), (val, ext, "val/test")):
        over = set(a.hostname) & set(b.hostname)
        assert not over, f"fuite {nom} : {len(over)} hôtes"
    report_extra = {"purged_from_train": int(train.url.map(hostname_of).isin(ext_hosts).sum())}

    report = {
        "train_urls": int(len(train)), "val_urls": int(len(val)), "external_test_urls": int(len(ext)),
        "labels": {"legitimate": int((train.label == 0).sum() + (val.label == 0).sum()),
                   "phishing": int((train.label == 1).sum() + (val.label == 1).sum())},
        "by_category": pd.concat([train, val])["category"].value_counts().to_dict(),
        "real_data_share_pct": round(float(
            (pd.concat([train, val]).source.isin(["phishing_database", "real_sitemap_collect"])).mean() * 100), 1),
        "by_source": pd.concat([train, val])["source"].value_counts().to_dict(),
        "unique_hostnames": int(pd.concat([train, val]).hostname.nunique()),
        "external_test_hostnames": int(ext.hostname.nunique()),
        "hostname_overlap_train_val": 0, "hostname_overlap_with_external": 0,
    }
    return train, val, ext, report


def audit(train: pd.DataFrame, val: pd.DataFrame) -> None:
    """Compare les distributions légitime / phishing : c'est là que naissent les biais."""
    sys.path.insert(0, str(ROOT))
    from src.feature_extractor import extract_url_features

    both = pd.concat([train, val])
    sample = both.sample(n=min(9000, len(both)), random_state=0)
    rows = []
    for u, l in zip(sample.url, sample.label):
        try:
            host = hostname_of(u)
            labels = [x for x in host.split(".") if x]
            sub = max(len(labels) - 2, 0) if len(labels) >= 2 else 0
            rows.append({"label": l, "sous_domaine": int(sub > 0),
                         "autonome": int(labels[0] == "www" if labels else 0),
                         "majuscules": int(any(c.isupper() for c in u)),
                         "requete": int("?" in u)})
        except Exception:
            continue
    d = pd.DataFrame(rows)
    print("\n=== audit : proportions par étiquette (en %) ===")
    tab = (d.groupby("label")[["sous_domaine", "autonome", "majuscules", "requete"]].mean() * 100).round(1)
    print(tab.rename(index={0: "légitime", 1: "phishing"}).to_string())
    print("\nUn écart faible est le but : il ne reste alors aucun raccourci de forme à exploiter.")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n-real", type=int, default=24000)
    ap.add_argument("--n-phish", type=int, default=18000)
    ap.add_argument("--n-family", type=int, default=1400)
    ap.add_argument("--n-dirty", type=int, default=6000)
    ap.add_argument("--n-unknown", type=int, default=7000)
    ap.add_argument("--report", action="store_true", help="ne rien écrire, seulement l'audit")
    args = ap.parse_args()

    train, val, ext, report = build(args.n_real, args.n_phish, args.n_family, args.n_dirty,
                                    args.n_unknown)
    log(f"train {len(train):,} / val {len(val):,} / test {len(ext):,}")
    log(f"catégories : {json.dumps(report['by_category'], ensure_ascii=False)}")

    audit(train, val)

    if args.report:
        return
    SPLITS.mkdir(parents=True, exist_ok=True)
    for name, part in (("train", train), ("val", val), ("external_test", ext)):
        part.to_csv(SPLITS / f"{name}.csv", index=False)
        log(f"data/splits/{name}.csv : {len(part):,} lignes")
    pd.concat([train, val]).to_csv(DATA / "urls_dataset_enriched.csv", index=False)
    (DATA / "enriched_dataset_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    log("corpus écrit")


if __name__ == "__main__":
    main()
