"""
Pipeline complet de génération du jeu de données anti-biais, d'entraînement hybride
(Branche NLP Char N-Grams + Branche Tabulaire 43 features) et d'évaluation comparative
(XGBoost vs LightGBM vs Random Forest).
"""

import json
import os
import random
from typing import Any, Dict, List

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
import shap
import xgboost as xgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split
from sklearn.pipeline import Pipeline

from src.feature_extractor import (
    FEATURE_METADATA,
    FEATURE_NAMES,
    PROTECTED_BRANDS,
    SUSPICIOUS_TLDS,
    TOP_TRANCO_DOMAINS,
    extract_url_features,
    normalize_url_input,
    split_hostname_parts,
)

RANDOM_SEED = 42

DYNAMIC_FEATURE_COLS = [
    "domain_age_days",
    "dns_valid_records",
    "tls_cert_trust_score",
    "redirect_count",
    "has_cross_domain_redirect",
    "has_external_form_action",
    "external_resources_ratio",
    "dom_obfuscation_flags",
]


# ============================================================================
# 1. EXTRACTION MORPHOLOGIQUE POUR LA BRANCHE NLP (CHAR N-GRAMS)
# ============================================================================

def _extract_morph_text(url: str) -> str:
    """
    Extrait une représentation morphologique du nom d'hôte et du chemin
    pour le sous-modèle NLP Character N-Grams.
    """
    _, parsed = normalize_url_input(url)
    host = (parsed.netloc or "").lower()
    if "@" in host:
        host = host.split("@")[-1]
    sub, dom, _ = split_hostname_parts(host)
    path = (parsed.path or "").lower()
    morph = f"{sub}.{dom}/{path[:45]}".strip("./")
    return morph


# ============================================================================
# 2. GÉNÉRATEUR DE JEU DE DONNÉES CYBER RÉALISTE & ANTI-BIAIS (3 600 URLs)
# ============================================================================

def generate_realistic_dataset(n_samples: int = 3600, seed: int = RANDOM_SEED) -> pd.DataFrame:
    """
    Construit un dataset équilibré (50% Légitime / 50% Phishing) sans raccourci artificiel :
      - Les URLs avec/sans query string et avec/sans chiffres sont présentes dans les deux classes.
      - Les URLs légitimes incluent des domaines Tranco ET 45% de domaines PME/Académiques/SaaS hors-Tranco,
        ainsi que des cas limites légitimes (pages /login d'entreprises, domaines .io/.xyz légitimes).
      - Les URLs de phishing couvrent 9 familles d'attaques réalistes (avec et sans paramètres Query),
        dont du Spear-Phishing furtif (URL propre sur .com/.fr trahie par le WHOIS récent et le DOM).
    """
    rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)
    half = n_samples // 2

    rows: List[Dict[str, Any]] = []

    # -------------------------------------------------------------------------
    # A. URLs LÉGITIMES (1 800 URLs)
    # -------------------------------------------------------------------------
    official_login_urls = [
        "https://www.paypal.com/signin",
        "https://www.paypal.com/myaccount/summary",
        "https://login.microsoftonline.com/common/oauth2/authorize",
        "https://account.microsoft.com/billing/orders",
        "https://appleid.apple.com/sign-in",
        "https://www.icloud.com/mail",
        "https://accounts.google.com/ServiceLogin",
        "https://mail.google.com/mail/u/0/",
        "https://www.amazon.fr/ap/signin",
        "https://www.amazon.com/gp/css/order-history",
        "https://www.netflix.com/fr/login",
        "https://www.facebook.com/login.php",
        "https://www.instagram.com/accounts/login/",
        "https://www.linkedin.com/uas/login",
        "https://cfs.impots.gouv.fr/enp/accueil.ex",
        "https://www.impots.gouv.fr/portail/particulier",
        "https://assure.ameli.fr/PortailAS/appmanager/PortailAS/assure",
        "https://login.orange.fr/",
        "https://espace-client.sfr.fr/mon-compte",
        "https://mabanque.bnpparibas/fr/connexion",
        "https://particuliers.societegenerale.fr/restitution/cns_listeprestation.html",
        "https://www.credit-agricole.fr/ca-paris/particulier/acceder-a-mes-comptes.html",
        "https://clients.boursobank.com/connexion/",
        "https://www.attijariwafabank.com/fr/espace-client",
        "https://attijarinet.com.ma/particulier/login",
        "https://www.cihbank.ma/espace-client",
        "https://www.bankofafrica.ma/fr/banque-a-distance",
        "https://www.albaridbank.ma/fr/particuliers/services-en-ligne",
        "https://www.inwi.ma/fr/espace-client/connexion",
        "https://www.iam.ma/particulier/assistance",
        "https://www.dhl.com/fr-fr/home/tracking.html",
        "https://www.chronopost.fr/tracking-no-cms/suivi-page",
        "https://www.laposte.fr/outils/suivre-vos-envois",
        "https://github.com/login",
        "https://dashboard.stripe.com/login",
        "https://account.docusign.com/oauth/auth",
        "https://www.binance.com/fr/login",
        "https://www.dropbox.com/login",
    ]

    legit_domains_tranco = list(TOP_TRANCO_DOMAINS)

    smb_roots = [
        "boulangerie", "clinique", "universite", "laboratoire", "festival", "librairie",
        "menuiserie", "pharmacie", "cabinet", "atelier", "hotel", "academie", "observatoire",
        "musee", "cooperative", "fondation", "institut", "syndicat", "mairie", "mediatheque",
        "architecte", "imprimerie", "logistique", "optique", "veterinaire", "conservatoire",
        "analytics", "datapulse", "cloudware", "greenenergy", "agrofood", "medtech", "edusoft",
        "marocdigital", "atlasconsulting", "casatech", "rabataccueil", "tangerport",
    ]
    smb_suffixes = [
        "central", "moderne", "sud", "nord", "atlas", "europe", "conseil", "services",
        "pro", "groupe", "solutions", "innovation", "partenaires", "littoral", "urbain", "",
    ]
    smb_tlds = ["fr", "ma", "com", "org", "net", "edu", "gov.ma", "ac.ma", "io", "co.uk"]

    short_paths = ["/", "", "/contact", "/about", "/fr", "/accueil", "/produits", "/tarifs", "/equipe", "/mentions-legales"]
    medium_paths = [
        "/actualites/2026/rapport-annuel",
        "/catalogue/produits/informatique",
        "/docs/getting-started/installation",
        "/fr/particuliers/offres",
        "/blog/securite-des-systemes-information",
        "/ressources/guides/guide-pratique.pdf",
        "/services/consultation-en-ligne",
        "/events/conference-annuelle-2026",
    ]
    deep_paths = [
        "/docs/stable/modules/generated/sklearn.ensemble.GradientBoostingClassifier.html",
        "/questions/74829102/how-to-interpret-shap-waterfall-plots-for-xgboost",
        "/pull/1492/commits/8f92a1c4b7e2d3019a",
        "/articles/2026/10/29/analyse-economique-et-technologique-du-secteur",
        "/wiki/Intelligence_artificielle_explicable",
    ]

    legit_queries = [
        "", "", "", "", "", "",  # ~65% sans query string
        "?lang=fr",
        f"?page={rng.randint(1, 15)}&sort=date",
        "?utm_source=newsletter&utm_medium=email",
        "?ref=nav_header_signin",
        "?id=48291&category=tech",
    ]

    for i in range(half):
        bucket = i % 10
        q_suffix = rng.choice(legit_queries)
        if q_suffix.startswith("?id="):
            q_suffix = f"?id={rng.randint(100, 99999)}&view=detail"

        if bucket in (0, 1):
            # 20% : Pages officielles de marques (dont pages de login légitimes)
            url = rng.choice(official_login_urls) + q_suffix
            cat = "legit_official_brand_or_login"
            is_top = 1
        elif bucket in (2, 3, 4):
            # 30% : Grands sites Tranco avec chemins courts ou moyens
            dom = rng.choice(legit_domains_tranco)
            sub = rng.choice(["www", "www", "", "", "fr", "docs"])
            host = f"{sub}.{dom}" if sub and not dom.startswith(sub + ".") else dom
            path = rng.choice(short_paths if rng.random() < 0.6 else medium_paths)
            scheme = "https" if rng.random() < 0.94 else "http"
            url = f"{scheme}://{host}{path}{q_suffix}"
            cat = "legit_standard_tranco"
            is_top = 1
        elif bucket == 5:
            # 10% : Grands sites ou universités avec chemins profonds (anti-Path Bias)
            dom = rng.choice(legit_domains_tranco)
            sub = rng.choice(["www", "www", "", "docs", "developer"])
            host = f"{sub}.{dom}" if sub and not dom.startswith(sub + ".") else dom
            path = rng.choice(deep_paths)
            url = f"https://{host}{path}{q_suffix}"
            cat = "legit_deep_complex"
            is_top = 1
        elif bucket in (6, 7, 8):
            # 30% : PME, universités, associations légitimes hors-Tranco
            r1 = rng.choice(smb_roots)
            r2 = rng.choice(smb_suffixes)
            dom_label = f"{r1}-{r2}" if (r2 and rng.random() < 0.25) else f"{r1}{r2}"
            tld = rng.choice(smb_tlds)
            sub = rng.choice(["www", "www", "", "", "blog"])
            host = f"{sub}.{dom_label}.{tld}" if sub else f"{dom_label}.{tld}"
            path = rng.choice(short_paths if rng.random() < 0.65 else medium_paths)
            scheme = "https" if rng.random() < 0.88 else "http"
            url = f"{scheme}://{host}{path}{q_suffix}"
            cat = "legit_smb_or_academic"
            is_top = 0
        else:
            # 10% : Cas limites légitimes ("Hard Negatives" : PME avec /login ou /account, ou TLD .xyz/.online)
            r1 = rng.choice(smb_roots)
            r2 = rng.choice(["app", "portal", "studio", "lab", "tech", "cloud", "connect"])
            sub_case = i % 3
            if sub_case == 0:
                tld = rng.choice(["fr", "ma", "com", "org", "net"])
                url = f"https://auth.{r1}-{r2}.{tld}/login/signin"
            elif sub_case == 1:
                tld = rng.choice(["xyz", "online", "site", "shop", "live"])
                url = f"https://www.{r1}-{r2}.{tld}/account/verify"
            else:
                fh = rng.choice(["vercel.app", "netlify.app", "pages.dev", "web.app"])
                url = f"https://{r1}-{r2}-{rng.randint(10,99)}.{fh}/login"
            cat = "legit_hard_edge_case"
            is_top = 0

        # Contexte dynamique/DOM réaliste avec recouvrement naturel (anti-seuil trivial)
        domain_age = int(np_rng.integers(300, 6500)) if is_top else int(np_rng.integers(60, 3200))
        if cat == "legit_hard_edge_case" and rng.random() < 0.35:
            domain_age = int(np_rng.integers(10, 75))
        dns_valid = 1 if rng.random() < 0.94 else 0
        tls_trust = round(float(np_rng.uniform(0.45, 0.98)), 2) if url.startswith("https://") else 0.0
        redirects = int(np_rng.choice([0, 1, 2, 3], p=[0.74, 0.19, 0.05, 0.02]))
        cross_redir = 1 if (redirects >= 2 and rng.random() < 0.12) else 0
        ext_form = 1 if rng.random() < 0.03 else 0
        ext_res = round(float(np_rng.uniform(0.05, 0.62)), 2)
        dom_flags = int(np_rng.choice([0, 1, 2], p=[0.90, 0.08, 0.02]))

        rows.append({
            "url": url,
            "label": 0,
            "category": cat,
            "domain_age_days": domain_age,
            "dns_valid_records": dns_valid,
            "tls_cert_trust_score": tls_trust,
            "redirect_count": redirects,
            "has_cross_domain_redirect": cross_redir,
            "has_external_form_action": ext_form,
            "external_resources_ratio": ext_res,
            "dom_obfuscation_flags": dom_flags,
        })

    # -------------------------------------------------------------------------
    # B. URLs DE PHISHING (1 800 URLs — 9 FAMILLES D'ATTAQUES, AVEC ET SANS QUERY)
    # -------------------------------------------------------------------------
    brands_list = list(PROTECTED_BRANDS.keys())
    susp_tlds_list = list(SUSPICIOUS_TLDS)
    normal_tlds_list = ["com", "net", "org", "info", "co", "fr", "ma", "eu"]
    action_words = [
        "login", "verify", "secure", "update", "account", "auth", "confirm",
        "signin", "validation", "espace-client", "facture", "remboursement", "securite",
    ]
    generic_root_words = [
        "portal", "gateway", "service", "center", "online", "support", "client",
        "check", "access", "connect", "session", "web", "system", "cloud", "direct",
    ]

    typo_variants = [
        ("paypal", ["paypa1", "paypai", "paaypal", "paypals", "paypa1-secure", "paypal-verif"]),
        ("microsoft", ["micr0soft", "rnicrosoft", "micros0ft", "microsoft-verify", "office365-login"]),
        ("apple", ["app1e", "applle", "icloud-check", "appleid-verify"]),
        ("amazon", ["arnazon", "amaz0n", "amazon-billing", "amazon-colis"]),
        ("netflix", ["netfl1x", "netfIix", "netflix-update", "netflix-facture"]),
        ("google", ["g00gle", "goog1e", "google-security", "accounts-google-check"]),
        ("ameli", ["ame1i", "ameli-sante", "ameli-remboursement"]),
        ("impots", ["imp0ts", "impots-remboursement", "impots-gouv-verif"]),
        ("orange", ["0range", "orange-facture", "orange-client-alerte"]),
        ("attijariwafa", ["attijari-wafa", "attijariwafa-login", "attijarinet-secure"]),
        ("cihbank", ["c1hbank", "cih-bank-client", "cihbank-alerte"]),
        ("bnpparibas", ["bnp-paribas", "bnpparibas-securite"]),
        ("creditagricole", ["credit-agrico1e", "ca-securite-client"]),
        ("dhl", ["dh1-express", "dhl-colis-douane"]),
        ("chronopost", ["chr0nopost", "chronopost-livraison"]),
        ("binance", ["b1nance", "binance-wallet-verify"]),
    ]

    punycode_domains = [
        "xn--pple-43d.com", "xn--pypal-4ve.com", "xn--micrsoft-6db.com",
        "xn--mazon-3qa.com", "xn--ntflix-bva.com", "xn--crditagricole-ggb.fr",
        "xn--amli-bpa.fr", "xn--impts-dua.com", "xn--orane-1ua.fr",
        "xn--cihbnk-3ta.ma", "xn--bnppribs-0ya.com", "xn--fceb0ok-2wa.com",
    ]

    free_hosts_list = [
        "ngrok-free.app", "trycloudflare.com", "000webhostapp.com", "pages.dev",
        "web.app", "firebaseapp.com", "duckdns.org", "ddns.net", "weebly.com", "vercel.app",
    ]

    for i in range(half):
        attack_type = i % 9
        scheme = "https" if rng.random() < 0.68 else "http"
        w1, w2 = rng.sample(generic_root_words, 2)

        # Seulement ~35% des URLs de phishing ont une query string (comme dans la réalité)
        if rng.random() < 0.35:
            q_phish = rng.choice([
                f"?session={rng.randint(1000, 999999)}",
                f"?user=client{rng.randint(1,99)}@entreprise.fr",
                "?cmd=_login-run&dispatch=5885d80a13c0db1f",
                "?return_to=/myaccount/verify",
            ])
        else:
            q_phish = ""

        if attack_type == 0:
            # 1. Subdomain Brand Spoofing
            brand = rng.choice(brands_list)
            act = rng.choice(action_words)
            tld = rng.choice(susp_tlds_list if rng.random() < 0.68 else normal_tlds_list)
            url = f"{scheme}://{brand}.com.{act}-{w1}.{w2}.{tld}/{act}/index.php{q_phish}"
            cat = "phish_subdomain_spoofing"

        elif attack_type == 1:
            # 2. Typosquatting & Leet-speak (souvent sans query string !)
            _, variants = rng.choice(typo_variants)
            dom_label = rng.choice(variants).lower()
            tld = rng.choice(normal_tlds_list if rng.random() < 0.70 else susp_tlds_list)
            act = rng.choice(action_words)
            sub = rng.choice(["www", "secure.login", "auth.portal", "account.verify", "login", ""])
            host = f"{sub}.{dom_label}.{tld}" if sub else f"{dom_label}.{tld}"
            url = f"{scheme}://{host}/{act}{q_phish}"
            cat = "phish_typosquatting"

        elif attack_type == 2:
            # 3. Homograph / Punycode IDN Attack
            p_dom = rng.choice(punycode_domains)
            act = rng.choice(action_words)
            sub_p = rng.choice(["www", "secure", "id.auth", "login"])
            url = f"https://{sub_p}.{p_dom}/{act}/signin{q_phish}"
            cat = "phish_homograph_punycode"

        elif attack_type == 3:
            # 4. Serveur / CMS légitime compromis à chemin profond
            r_smb = rng.choice(smb_roots)
            tld = rng.choice(["com", "fr", "net", "org"])
            brand = rng.choice(brands_list)
            cms_dir = rng.choice([
                "/wp-includes/js/tinymce/plugins/compat3x",
                "/wp-content/uploads/2026/10/cache/session",
                "/assets/vendor/bootstrap/css/modules/auth",
                "/cgi-bin/webscr/cmd-login/update",
            ])
            url = f"{scheme}://www.{r_smb}-{w1}.{tld}{cms_dir}/{brand}/login.php{q_phish}"
            cat = "phish_compromised_cms_deep"

        elif attack_type == 4:
            # 5. Free Hosting / Cloud Tunnel / DDNS
            fh = rng.choice(free_hosts_list)
            brand = rng.choice(brands_list)
            act = rng.choice(action_words)
            tok = "".join(rng.choices("abcdef0123456789", k=5))
            url = f"https://{brand}-{act}-{tok}.{fh}/{act}/login.html{q_phish}"
            cat = "phish_free_hosting_tunnel"

        elif attack_type == 5:
            # 6. Adresse IP brute et/ou Port non-standard
            ip = f"{rng.randint(41, 212)}.{rng.randint(10, 250)}.{rng.randint(1, 254)}.{rng.randint(2, 253)}"
            port = rng.choice([":8080", ":8443", ":8888", ":8000", ""])
            brand = rng.choice(brands_list)
            url = f"http://{ip}{port}/{brand}/owa/auth/logon.aspx{q_phish}"
            cat = "phish_raw_ip_port"

        elif attack_type == 6:
            # 7. Open Redirect / Obfuscation '@' / Raccourcisseur d'URL
            sub_kind = i % 3
            brand = rng.choice(brands_list)
            tld = rng.choice(susp_tlds_list)
            if sub_kind == 0:
                url = f"https://login.{brand}.com@{w1}-{w2}.{tld}/auth/signin.php"
            elif sub_kind == 1:
                url = f"https://www.google.com/url?sa=t&url=http://{brand}-{w1}.{tld}/login/verify.php"
            else:
                shortener = rng.choice(["bit.ly", "tinyurl.com", "is.gd", "rb.gy", "cutt.ly"])
                code = "".join(rng.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=7))
                url = f"https://{shortener}/{code}"
            cat = "phish_redirect_or_obfuscated"

        elif attack_type == 7:
            # 8. DGA (Haute entropie) & Malware/Archive Dropper
            dga_label = "".join(rng.choices("xzqkwjmvbplrt9874321", k=rng.randint(13, 18)))
            tld = rng.choice(susp_tlds_list)
            ext = rng.choice(["/facture_2026.zip", "/update_securite.exe", "/document_urgent.scr", "/gate/login.php"])
            url = f"http://{dga_label}.{tld}{ext}{q_phish}"
            cat = "phish_dga_or_malware_drop"

        else:
            # 9. Spear-Phishing Furtif ("Zero-Day Stealth" : domaine générique sur .com/.fr/.net
            # sans marque connue ni TLD exotique, mais page de collecte d'identifiants sur domaine tout neuf)
            stealth_prefixes = ["portail", "espace", "acces", "messagerie", "intranet", "document", "dossier", "courrier", "facturation", "collaborateur"]
            stealth_suffixes = ["interne", "partage", "consultation", "entreprise", "direction", "archive", "numerique", "confidentiel", "rh", "service"]
            dom_label = f"{rng.choice(stealth_prefixes)}-{rng.choice(stealth_suffixes)}"
            tld = rng.choice(["com", "fr", "ma", "net", "org"])
            clean_path = rng.choice(["/connexion", "/auth/session", "/portail/acces", "/document/ouverture", "/webmail/index.html"])
            url = f"https://www.{dom_label}.{tld}{clean_path}"
            cat = "phish_stealth_spearphishing"

        # Contexte dynamique/DOM réaliste pour site de phishing (avec recouvrement naturel)
        if cat == "phish_compromised_cms_deep":
            domain_age = int(np_rng.integers(200, 2400))
            dns_valid = 1
        elif cat == "phish_stealth_spearphishing":
            domain_age = int(np_rng.integers(1, 22)) if rng.random() < 0.85 else int(np_rng.integers(25, 190))
            dns_valid = 0 if rng.random() < 0.75 else 1
        else:
            domain_age = int(np_rng.integers(0, 35)) if rng.random() < 0.82 else int(np_rng.integers(36, 400))
            dns_valid = 0 if rng.random() < 0.65 else 1

        tls_trust = round(float(np_rng.uniform(0.18, 0.72)), 2) if url.startswith("https://") else 0.0
        redirects = int(np_rng.choice([0, 1, 2, 3, 4], p=[0.24, 0.28, 0.25, 0.15, 0.08]))
        cross_redir = 1 if (redirects >= 1 and rng.random() < 0.68) else 0
        ext_form = 1 if (cat == "phish_stealth_spearphishing" and rng.random() < 0.88) else (1 if rng.random() < 0.72 else 0)
        ext_res = round(float(np_rng.uniform(0.22, 0.94)), 2)
        dom_flags = int(np_rng.choice([0, 1, 2, 3], p=[0.25, 0.35, 0.26, 0.14]))

        rows.append({
            "url": url,
            "label": 1,
            "category": cat,
            "domain_age_days": domain_age,
            "dns_valid_records": dns_valid,
            "tls_cert_trust_score": tls_trust,
            "redirect_count": redirects,
            "has_cross_domain_redirect": cross_redir,
            "has_external_form_action": ext_form,
            "external_resources_ratio": ext_res,
            "dom_obfuscation_flags": dom_flags,
        })

    df = pd.DataFrame(rows)
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


# ============================================================================
# 3. MODÈLE HYBRIDE & BENCHMARK D'ENTRAÎNEMENT
# ============================================================================

def build_char_ngram_pipeline() -> Pipeline:
    """
    Construit la Branche 1 (NLP Morphologique) :
    TF-IDF sur n-grammes de caractères (3 à 4) fortement régularisé pour fournir un signal
    morphologique complémentaire sans écraser les 42 features expertes dans XGBoost.
    """
    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                ngram_range=(3, 4),
                max_features=300,
                min_df=5,
                sublinear_tf=True,
            ),
        ),
        (
            "clf",
            LogisticRegression(
                C=0.10,
                max_iter=500,
                random_state=RANDOM_SEED,
            ),
        ),
    ])


def extract_feature_matrix(
    df: pd.DataFrame,
    nlp_scores: np.ndarray,
    include_dynamic: bool = True,
) -> pd.DataFrame:
    """Construit la matrice X des 43 features ordonnées pour un DataFrame d'URLs."""
    feature_dicts = []
    for idx, row in df.iterrows():
        if include_dynamic:
            dyn_ctx = {col: row[col] for col in DYNAMIC_FEATURE_COLS if col in row}
        else:
            dyn_ctx = None
        f_dict = extract_url_features(
            url=row["url"],
            dynamic_context=dyn_ctx,
            nlp_score=float(nlp_scores[idx]),
        )
        feature_dicts.append(f_dict)
    X = pd.DataFrame(feature_dicts)[FEATURE_NAMES]
    return X


def evaluate_predictions(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> Dict[str, Any]:
    """Calcule l'ensemble des métriques SOC (Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC, FPR, Matrice)."""
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)

    fpr_curve, tpr_curve, _ = roc_curve(y_true, y_prob)
    idx_roc = np.linspace(0, len(fpr_curve) - 1, min(50, len(fpr_curve))).astype(int)

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "roc_curve": {
            "fpr": [round(float(x), 4) for x in fpr_curve[idx_roc]],
            "tpr": [round(float(x), 4) for x in tpr_curve[idx_roc]],
        },
    }


def run_training_pipeline(
    data_dir: str = "data",
    models_dir: str = "models",
) -> Dict[str, Any]:
    """Exécute l'intégralité du pipeline Data Science et sauvegarde les modèles et métriques."""
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(models_dir, exist_ok=True)

    print("[1/6] Génération du jeu de données réaliste et anti-biais (3 600 URLs)...")
    df = generate_realistic_dataset(n_samples=3600, seed=RANDOM_SEED)
    dataset_path = os.path.join(data_dir, "urls_dataset.csv")
    df.to_csv(dataset_path, index=False)
    print(f"      -> Dataset sauvegardé dans {dataset_path} ({len(df)} lignes).")

    train_df, test_df = train_test_split(
        df,
        test_size=0.20,
        stratify=df["category"],
        random_state=RANDOM_SEED,
    )
    train_df = train_df.reset_index(drop=True)
    test_df = test_df.reset_index(drop=True)

    y_train = train_df["label"].values
    y_test = test_df["label"].values

    # -------------------------------------------------------------------------
    # Branche 1 : Modèle NLP Morphologique (TF-IDF Char N-Grams)
    # -------------------------------------------------------------------------
    print("[2/6] Entraînement de la Branche 1 : NLP Morphologique (TF-IDF Char N-Grams)...")
    train_morph_texts = [_extract_morph_text(u) for u in train_df["url"]]
    test_morph_texts = [_extract_morph_text(u) for u in test_df["url"]]

    char_ngram_model = build_char_ngram_pipeline()
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)

    oof_nlp_probs = cross_val_predict(
        char_ngram_model,
        train_morph_texts,
        y_train,
        cv=cv,
        method="predict_proba",
    )[:, 1]

    rng_noise = np.random.default_rng(RANDOM_SEED)
    oof_nlp_probs_reg = np.clip(
        oof_nlp_probs + rng_noise.normal(0, 0.14, size=len(oof_nlp_probs)),
        0.02,
        0.98,
    )

    char_ngram_model.fit(train_morph_texts, y_train)
    test_nlp_probs = char_ngram_model.predict_proba(test_morph_texts)[:, 1]

    # -------------------------------------------------------------------------
    # Extraction de la matrice des 43 features
    # -------------------------------------------------------------------------
    print("[3/6] Extraction des 43 features multi-familles sur Train et Test...")
    X_train_full = extract_feature_matrix(train_df, oof_nlp_probs_reg, include_dynamic=True)
    X_test_full = extract_feature_matrix(test_df, test_nlp_probs, include_dynamic=True)
    X_test_static = extract_feature_matrix(test_df, test_nlp_probs, include_dynamic=False)

    # Augmentation "Static-Aware" :
    X_train_static_copy = X_train_full.copy()
    X_train_static_copy[DYNAMIC_FEATURE_COLS] = np.nan

    X_train_combined = pd.concat([X_train_full, X_train_static_copy], axis=0, ignore_index=True)
    y_train_combined = np.concatenate([y_train, y_train], axis=0)

    # -------------------------------------------------------------------------
    # Branche 2 : Entraînement de XGBoost, LightGBM et Random Forest
    # -------------------------------------------------------------------------
    print("[4/6] Entraînement du modèle principal XGBoost et des modèles comparatifs (LightGBM, Random Forest)...")

    xgb_model = xgb.XGBClassifier(
        n_estimators=240,
        max_depth=5,
        learning_rate=0.05,
        subsample=0.80,
        colsample_bytree=0.45,
        colsample_bylevel=0.70,
        reg_alpha=0.8,
        reg_lambda=2.0,
        min_child_weight=4,
        objective="binary:logistic",
        eval_metric="logloss",
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    xgb_model.fit(X_train_combined, y_train_combined)

    lgbm_model = lgb.LGBMClassifier(
        n_estimators=220,
        max_depth=5,
        num_leaves=20,
        learning_rate=0.05,
        subsample=0.80,
        colsample_bytree=0.45,
        reg_alpha=0.8,
        reg_lambda=2.0,
        random_state=RANDOM_SEED,
        verbose=-1,
        n_jobs=-1,
    )
    lgbm_model.fit(X_train_combined, y_train_combined)

    train_medians = X_train_full.median().to_dict()
    rf_model = RandomForestClassifier(
        n_estimators=180,
        max_depth=8,
        min_samples_leaf=5,
        max_features="sqrt",
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    rf_model.fit(X_train_static_copy.fillna(train_medians), y_train)

    # -------------------------------------------------------------------------
    # Évaluation rigoureuse sur le jeu de Test (720 URLs jamais vues)
    # -------------------------------------------------------------------------
    print("[5/6] Évaluation comparative et calcul des métriques SOC...")
    xgb_prob_full = xgb_model.predict_proba(X_test_full)[:, 1]
    xgb_prob_static = xgb_model.predict_proba(X_test_static)[:, 1]

    lgbm_prob_full = lgbm_model.predict_proba(X_test_full)[:, 1]
    rf_prob_static = rf_model.predict_proba(X_test_static.fillna(train_medians))[:, 1]

    benchmarks = {
        "XGBoost (Hybride Complet : URL + NLP + Domaine/DOM)": evaluate_predictions(y_test, xgb_prob_full),
        "LightGBM (Hybride Complet : URL + NLP + Domaine/DOM)": evaluate_predictions(y_test, lgbm_prob_full),
        "XGBoost (Mode Statique Rapide : URL + NLP seuls)": evaluate_predictions(y_test, xgb_prob_static),
        "Random Forest (Baseline Statique)": evaluate_predictions(y_test, rf_prob_static),
        "Branche NLP seule (TF-IDF Char N-Grams)": evaluate_predictions(y_test, test_nlp_probs),
    }

    test_eval_df = test_df[["url", "label", "category"]].copy()
    test_eval_df["prob_full"] = xgb_prob_full
    test_eval_df["pred_full"] = (xgb_prob_full >= 0.5).astype(int)
    test_eval_df["prob_static"] = xgb_prob_static
    test_eval_df["pred_static"] = (xgb_prob_static >= 0.5).astype(int)

    category_breakdown = []
    for cat, grp in test_eval_df.groupby("category"):
        acc_full = float((grp["pred_full"] == grp["label"]).mean())
        acc_stat = float((grp["pred_static"] == grp["label"]).mean())
        category_breakdown.append({
            "category": cat,
            "type": "Phishing" if grp["label"].iloc[0] == 1 else "Légitime",
            "count": int(len(grp)),
            "accuracy_full": round(acc_full, 4),
            "accuracy_static": round(acc_stat, 4),
            "mean_risk_score_full": round(float(grp["prob_full"].mean()) * 100, 1),
            "mean_risk_score_static": round(float(grp["prob_static"].mean()) * 100, 1),
        })

    # -------------------------------------------------------------------------
    # Calcul des importances globales SHAP (TreeSHAP) sur le jeu de test
    # -------------------------------------------------------------------------
    print("[6/6] Calcul des importances globales TreeSHAP et sauvegarde des modèles...")
    explainer = shap.TreeExplainer(xgb_model)
    shap_values_test = explainer.shap_values(X_test_full)
    mean_abs_shap = np.abs(shap_values_test).mean(axis=0)

    X_train_clean_stats = extract_feature_matrix(
        train_df,
        char_ngram_model.predict_proba(train_morph_texts)[:, 1],
        include_dynamic=True,
    )

    global_shap_ranking = []
    for idx, fname in enumerate(FEATURE_NAMES):
        meta = next(m for m in FEATURE_METADATA if m["name"] == fname)
        global_shap_ranking.append({
            "name": fname,
            "label_fr": meta["label_fr"],
            "family": meta["family"],
            "is_dynamic": meta["is_dynamic"],
            "mean_abs_shap": round(float(mean_abs_shap[idx]), 4),
            "xgb_gain_importance": round(float(xgb_model.feature_importances_[idx]), 4),
            "mean_legit": round(float(X_train_clean_stats.loc[y_train == 0, fname].mean()), 4),
            "mean_phish": round(float(X_train_clean_stats.loc[y_train == 1, fname].mean()), 4),
        })

    global_shap_ranking.sort(key=lambda x: x["mean_abs_shap"], reverse=True)

    family_importance: Dict[str, float] = {}
    total_shap_sum = sum(item["mean_abs_shap"] for item in global_shap_ranking) or 1.0
    for item in global_shap_ranking:
        fam = item["family"]
        family_importance[fam] = family_importance.get(fam, 0.0) + item["mean_abs_shap"]

    family_summary = [
        {
            "family": fam,
            "total_mean_abs_shap": round(val, 4),
            "share_pct": round((val / total_shap_sum) * 100, 1),
        }
        for fam, val in sorted(family_importance.items(), key=lambda kv: kv[1], reverse=True)
    ]

    joblib.dump(xgb_model, os.path.join(models_dir, "xgboost_phishing.joblib"))
    joblib.dump(lgbm_model, os.path.join(models_dir, "lightgbm_phishing.joblib"))
    joblib.dump(rf_model, os.path.join(models_dir, "rf_phishing.joblib"))
    joblib.dump(char_ngram_model, os.path.join(models_dir, "char_ngram_pipeline.joblib"))

    eval_report = {
        "dataset_summary": {
            "total_urls": int(len(df)),
            "train_urls": int(len(train_df)),
            "test_urls": int(len(test_df)),
            "num_features": len(FEATURE_NAMES),
            "static_features": sum(1 for m in FEATURE_METADATA if not m["is_dynamic"]),
            "dynamic_features": sum(1 for m in FEATURE_METADATA if m["is_dynamic"]),
        },
        "benchmarks": benchmarks,
        "category_breakdown": sorted(category_breakdown, key=lambda x: (x["type"], x["category"])),
        "global_shap_importance": global_shap_ranking,
        "family_shap_summary": family_summary,
        "train_medians": {k: round(float(v), 4) for k, v in train_medians.items()},
        "expected_base_value_logodds": round(float(np.atleast_1d(explainer.expected_value)[0]), 4),
    }

    with open(os.path.join(models_dir, "evaluation_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(eval_report, f, indent=2, ensure_ascii=False)

    with open(os.path.join(models_dir, "feature_metadata.json"), "w", encoding="utf-8") as f:
        json.dump(FEATURE_METADATA, f, indent=2, ensure_ascii=False)

    print("      -> Tous les modèles et rapports JSON ont été générés avec succès dans models/ !")
    return eval_report


if __name__ == "__main__":
    report = run_training_pipeline()
    print("\n=== RÉSUMÉ DES PERFORMANCES SUR LE JEU DE TEST (720 URLs) ===")
    for model_name, metrics in report["benchmarks"].items():
        print(
            f"• {model_name:52s} | F1: {metrics['f1_score']:.4f} | "
            f"ROC-AUC: {metrics['roc_auc']:.4f} | Recall: {metrics['recall']:.4f} | "
            f"FPR: {metrics['false_positive_rate']:.4f}"
        )
    print("\n=== IMPORTANCE TREESHAP PAR FAMILLE DE FEATURES ===")
    for fam in report["family_shap_summary"]:
        print(f"  - {fam['family']:36s} : {fam['share_pct']:5.1f}% (sum|SHAP| = {fam['total_mean_abs_shap']:.3f})")
    print("\n=== TOP 12 FEATURES SELON TREESHAP (MEAN |SHAP|) ===")
    for idx, feat in enumerate(report["global_shap_importance"][:12], 1):
        print(
            f"  {idx:2d}. {feat['name']:28s} ({feat['family']}) : "
            f"mean|SHAP| = {feat['mean_abs_shap']:.4f} "
            f"[Légit: {feat['mean_legit']} vs Phish: {feat['mean_phish']}]"
        )
