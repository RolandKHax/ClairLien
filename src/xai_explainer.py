"""
Moteur d'Explicabilité (XAI) à 3 niveaux orienté Analyste SOC :
  - Niveau 1 : Explicabilité mathématique exacte via TreeSHAP (Waterfall local & contributions par famille).
  - Niveau 2 : Explicabilité spatiale par décomposition anatomique de l'URL.
  - Niveau 3 : Traducteur sémantique SOC (diagnostic en français naturel, taxonomie d'attaque et Playbook).
"""

import json
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
import shap

from src.feature_extractor import (
    FEATURE_META_BY_NAME,
    FEATURE_METADATA,
    FEATURE_NAMES,
    decompose_url_anatomy,
    extract_url_features,
    normalize_url_input,
    split_hostname_parts,
)

# Valeur habituelle de la variable sur le corpus d'entraînement (médiane des
# URL légitimes) et les trois lectures factuelles possibles : en dessous, égale,
# au-dessus. Sert à commenter un indice sans jamais traduire le signe d'une
# contribution en jugement : la même valeur produit toujours la même phrase,
# quel que soit le verdict affiché.
HABITUDES_CORPUS = {
    "num_underscores": (0, ("Le corpus n'en compte aucun d'ordinaire.",
                            "Comme d'ordinaire sur le corpus.",
                            "Plus de tirets bas que d'ordinaire.")),
    "num_slashes": (2, ("Moins profond que d'ordinaire.",
                        "La profondeur est celle du corpus.",
                        "Plus profond que d'ordinaire.")),
    "num_query_params": (0, ("Aucun paramètre, comme d'ordinaire sur le corpus.",
                             "Aucun paramètre, comme d'ordinaire sur le corpus.",
                             "Des paramètres après le point d'interrogation, plus que d'ordinaire.")),
    "num_hyphens_hostname": (0, ("Aucun tiret, comme d'ordinaire.",
                                 "Comme d'ordinaire sur le corpus.",
                                 "Des tirets dans le nom d'hôte, plus que d'ordinaire.")),
    # un « .com » porte un point, un « .ma » ou « .co.uk » en porte deux : on le
    # rappelle, sinon « moins de points que d'ordinaire » a l'air d'un indice
    "num_dots": (2, ("Moins de points que d'ordinaire (un domaine en « .com » n'en compte qu'un seul).",
                     "Autant de points que d'ordinaire.",
                     "Plus de points que d'ordinaire.")),
    "subdomain_of_known_domain": (0, ("Aucun sous-domaine rattaché à un domaine établi.",
                                      "Le domaine s'écrit directement, sans sous-domaine ajouté.",
                                      "Le domaine est précédé d'un sous-domaine.")),
    "brand_left_of_domain": (0, ("Aucune marque placée à gauche du domaine.",
                                 "Comme d'ordinaire sur le corpus.",
                                 "Une marque connue est placée à gauche du domaine.")),
    "brand_on_unknown_domain": (0, ("Aucune marque connue évoquée sur un domaine inconnu.",
                                    "Comme d'ordinaire sur le corpus.",
                                    "Une marque connue est évoquée sur un domaine inconnu.")),
    "hex_encoding_count": (0, ("Aucun encodage hexadécimal.",
                               "Comme d'ordinaire sur le corpus.",
                               "Des séquences hexadécimales, comme dans les adresses générées automatiquement.")),
    "uppercase_ratio": (0.00, ("Aucune majuscule.",
                               "Aucune majuscule, comme d'ordinaire sur le corpus.",
                               "Des majuscules dans l'adresse, plus que d'ordinaire.")),
    "special_char_ratio": (0.19, ("Moins de caractères spéciaux que d'ordinaire ({reel} %).",
                                  "Autant de caractères spéciaux que d'ordinaire ({reel} %).",
                                  "Plus de caractères spéciaux que d'ordinaire ({reel} %).")),
    "digit_ratio_url": (0.00, ("Aucun chiffre dans l'adresse, comme d'ordinaire.",
                               "Aucun chiffre dans l'adresse, comme d'ordinaire.",
                               "Des chiffres dans l'adresse, plus que d'ordinaire.")),
    "avg_token_length": (5.3, ("Des blocs plus courts que d'ordinaire ({reel} caractères).",
                               "Des blocs de longueur courante ({reel} caractères).",
                               "Des blocs plus longs que d'ordinaire ({reel} caractères).")),
    "vowel_consonant_ratio": (0.60, ("Moins de voyelles que d'ordinaire ({reel} %).",
                                     "Autant de voyelles que d'ordinaire ({reel} %).",
                                     "Plus de voyelles que d'ordinaire ({reel} %).")),
}


def _extract_morph_text(url: str, domain_in_reference: bool = False) -> str:
    """Extrait la représentation morphologique pour la branche NLP Char N-Grams.

    Le classifieur de caractères a appris sur un corpus où les adresses piégées
    portent presque toutes un domaine absent des classements. Devant
    ``web.whatsapp.com``, il ne voit que la chaîne « web.whatsapp » et lui
    applique la même méfiance : trois lettres banales deviennent un signal.
    Privée du nom de domaine déjà établi, la lecture lexicale reste utile — elle
    juge encore le sous-domaine et le chemin, qui sont les endroits où
    l'usurpation se cache.
    """
    _, parsed = normalize_url_input(url)
    host = (parsed.netloc or "").lower()
    if "@" in host:
        host = host.split("@")[-1]
    sub, dom, _ = split_hostname_parts(host)
    path = (parsed.path or "").lower()
    if domain_in_reference:
        return f"{sub or 'www'}/{path[:45]}".strip("/")
    return f"{sub}.{dom}/{path[:45]}".strip("./")


def morph_text_for_model(url: str) -> str:
    """Texte vu par la lecture lexicale, selon que le domaine est établi ou non."""
    from src.feature_extractor import reputation_rank_of, split_hostname_parts

    _, parsed = normalize_url_input(url)
    host = (parsed.netloc or "").lower().split("@")[-1]
    _, dom, tld = split_hostname_parts(host)
    domaine = f"{dom}.{tld}" if tld else dom
    return _extract_morph_text(url, domain_in_reference=False)


def pct_fr(x: float, dec: int = 1) -> str:
    """Pourcentage à la française : 19,8 % et non 19.8%."""
    return f"{x * 100:.{dec}f}".replace(".", ",") + " %"


class PhishGuardExplainer:
    """
    Moteur d'inférence hybride et d'explicabilité XAI (XGBoost + TreeSHAP + Consensus Multi-Modèles).
    """

    def __init__(self, models_dir: str = "models"):
        self.models_dir = models_dir
        self.pipeline_path = os.path.join(models_dir, "serving_pipeline.joblib")
        try:
            bundle = joblib.load(self.pipeline_path)
            self.nlp_branch = bundle["nlp"]
            self.xgb_model = bundle["xgb"]
            # coefficients réels du mélange logistique : w_arbre, w_texte, biais.
            # L'ancienne formule (alpha fixe + tau) ne correspondait pas à la
            # régression ajustée : le service et l'évaluation ne donnaient pas
            # le même score pour la même adresse.
            blender = bundle["blender"]
            self.coef_tree = float(blender.coef_[0][0])
            self.coef_nlp = float(blender.coef_[0][1])
            self.biais = float(blender.intercept_[0])
            self.decision_threshold = float(bundle.get("threshold", 0.5))
            self.mode_empile = True
        except Exception:
            # Repli : modèles séparés, pas de calibration sur l'arbre
            self.nlp_branch = joblib.load(os.path.join(models_dir, "char_ngram_pipeline.joblib"))
            self.xgb_model = joblib.load(os.path.join(models_dir, "xgboost_phishing.joblib"))
            self.coef_tree, self.coef_nlp, self.biais = 1.0, 0.0, 0.0
            self.mode_empile = False
            self.decision_threshold = 0.5
        self.lgbm_model = joblib.load(os.path.join(models_dir, "lightgbm_phishing.joblib"))
        self.rf_model = joblib.load(os.path.join(models_dir, "rf_phishing.joblib"))
        self.char_ngram_model = joblib.load(os.path.join(models_dir, "char_ngram_pipeline.joblib"))

        with open(os.path.join(models_dir, "evaluation_metrics.json"), "r", encoding="utf-8") as f:
            self.eval_report = json.load(f)

        self.train_medians = self.eval_report.get("train_medians", {})
        self.tree_explainer = shap.TreeExplainer(self.xgb_model)
        self.base_value = float(np.atleast_1d(self.tree_explainer.expected_value)[0])

    def _translate_feature_to_soc_narrative(
        self,
        fname: str,
        fval: float,
        shap_val: float,
        anatomy: Dict[str, Any],
        verdict_level: str | None = None,
        features_dict: Dict[str, float] | None = None,
    ) -> str:
        """
        Traduit une caractéristique technique et sa contribution SHAP en une explication
        métier claire et directement exploitable par un analyste SOC.
        """
        is_risk = shap_val > 0
        brand_info = anatomy.get("brand_analysis", {})
        imp_brand = (brand_info.get("impersonated_brand") or "").upper()
        typo_brand = (brand_info.get("typosquatted_brand") or "").upper()
        sens_words = anatomy.get("matched_sensitive_words", [])

        if fname == "brand_in_subdomain_or_path":
            if fval >= 1.0:
                b_str = f" ({imp_brand})" if imp_brand else ""
                return (
                    f"Usurpation de marque détectée{b_str} dans le sous-domaine ou le chemin alors que "
                    f"le domaine principal enregistré ('{anatomy['registrable_domain']}') n'est pas officiel."
                )
            return "Aucune marque protégée n'est usurpée dans les sous-domaines ou le chemin."

        if fname == "min_brand_levenshtein_dist":
            if fval <= 0.30:
                b_str = f" ciblant '{typo_brand}'" if typo_brand else ""
                return (
                    f"Forte suspicion de Typosquatting / Imitation lexicale{b_str} "
                    f"(distance d'édition normalisée très faible = {fval:.2f})."
                )
            # Une distance élevée est une ABSENCE de ressemblance : rassurant,
            # quelle que soit la contribution. Le dire tel quel évite qu'elle
            # apparaisse dans « ce qui pousse vers l'alerte ».
            return (f"Aucune ressemblance trompeuse avec une marque connue "
                    f"(écart mesuré : {fval:.2f}, d'autant plus proche de 1 que le nom est "
                    "éloigné des marques suivies).")

        if fname == "domain_in_top_tranco":
            # Le rang 1 est une position, pas un compte : « parmi les 1 sites les
            # plus consultés au monde » était faux pour google.com.
            rang = features_dict.get("tranco_rank") if isinstance(features_dict, dict) else None
            if fval >= 1.0:
                if rang and 1 <= rang <= 200_000:
                    return (f"Le domaine racine '{anatomy['registrable_domain']}' figure au "
                            f"{int(rang)}e rang des domaines les plus consultés au monde.")
                if rang and rang < 1_500_000:
                    return (f"Le domaine racine '{anatomy['registrable_domain']}' figure dans un "
                            f"classement mondial, à une place secondaire (rang {int(rang)}).")
                return (f"Le domaine racine '{anatomy['registrable_domain']}' appartient aux "
                        "classements mondiaux de réputation (Tranco, Majestic).")
            return f"Le domaine '{anatomy['registrable_domain']}' est absent des listes de réputation mondiales (domaine inconnu ou secondaire)."

        if fname == "has_punycode_or_homograph":
            if fval >= 1.0:
                return "Alerte critique : utilisation d'un encodage Punycode ('xn--') ou de caractères non-ASCII pour imiter visuellement un alphabet légitime (Attaque Homographe IDN)."
            return "Aucun encodage Punycode ou caractère homographe détecté."

        if fname == "has_ip_address":
            if fval >= 1.0:
                return f"L'hôte est une adresse IP brute ({anatomy['hostname']}) au lieu d'un nom de domaine DNS enregistré."
            return "L'hôte utilise un nom de domaine textuel standard (pas d'adresse IP brute)."

        if fname == "has_non_standard_port":
            if fval >= 1.0:
                return f"Connexion sur un port réseau non-standard (:{anatomy['port']}), typique d'un serveur de phishing temporaire."
            return "Utilisation des ports web standards (80/443)."

        if fname == "is_suspicious_tld":
            if fval >= 1.0:
                return f"L'extension '.{anatomy['tld']}' fait partie des extensions à bas coût les plus utilisées par les campagnes de phishing."
            return f"L'extension '.{anatomy['tld']}' est une extension courante, à réputation normale."

        if fname == "is_free_hosting_or_tunnel":
            if fval >= 1.0:
                return f"Hébergement sur un service gratuit, tunnel cloud ou DNS dynamique ('{anatomy['registrable_domain']}') fréquemment détourné."
            return "Le site n'est pas hébergé sur un tunnel ou hébergeur gratuit à risque."

        if fname == "is_url_shortener":
            if fval >= 1.0:
                return f"Utilisation d'un service raccourcisseur d'URL ('{anatomy['registrable_domain']}') masquant la vraie destination finale."
            return "Absence de raccourcisseur d'URL."

        if fname == "sensitive_words_count":
            if fval >= 1.0:
                w_list = ", ".join(sens_words[:5])
                n = int(fval)
                return (f"{n} mot{'s' if n > 1 else ''}-clé{'s' if n > 1 else ''} de connexion ou "
                        f"d'urgence dans l'adresse : {w_list}.")
            return "Aucun terme d'urgence ou de mire de connexion détecté dans la syntaxe de l'URL."

        if fname == "has_at_symbol":
            if fval >= 1.0:
                return "Présence du caractère '@' dans l'URL (technique d'obfuscation d'identifiant ou passage d'email cible en clair)."
            return "Pas d'obfuscation par symbole '@'."

        if fname == "has_double_slash_path":
            if fval >= 1.0:
                return "Présence d'un double slash '//' ou d'une URL imbriquée après le nom d'hôte, signalant une redirection ouverte (Open Redirect)."
            return "Pas de redirection ouverte détectée dans le chemin."

        if fname == "subdomain_depth":
            if fval >= 2.0:
                return (f"L'adresse empile {int(fval)} niveaux de sous-domaines ('{anatomy['subdomain']}'), "
                        f"un empilement qui sert souvent à cacher le vrai domaine.")
            if fval >= 1.0:
                return "Un seul niveau de sous-domaine : c'est la forme la plus courante."
            return "Pas de sous-domaine empilé : le domaine s'écrit directement."

        if fname == "tranco_rank":
            if fval >= 1_500_000:
                return ("Le domaine n'apparaît dans aucun classement de réputation : "
                        "personne ne le connaît, ni les internautes ni les annuaires.")
            if fval <= 200_000:
                return f"Le domaine occupe le {int(fval)}e rang des domaines les plus consultés au monde."
            return f"Le domaine existe dans les classements, à une place secondaire ({int(fval)})."

        if fname == "path_length":
            n = int(fval)
            mot = "caractère" if n <= 1 else "caractères"
            if n > 40:
                return (f"Le chemin après le domaine compte {n} {mot}, ce qui est très long "
                        "et noie le vrai domaine.")
            if n > 15:
                return f"Le chemin après le domaine compte {n} {mot}, une longueur moyenne."
            return f"Le chemin après le domaine compte {n} {mot}, ce qui reste court."

        if fname == "num_hyphens_hostname":
            if fval >= 2.0:
                return f"Le nom d'hôte contient {int(fval)} tirets, une habitude fréquente dans les adresses fabriquées pour imiter une marque."
            return f"Le nombre de tirets reste normal dans le nom d'hôte."

        # Même règle que pour les longueurs : on décrit la mesure par rapport au
        # seuil, jamais par rapport au verdict. Sinon une même valeur (entropie de
        # 4,44, densité de chiffres) change de phrase selon la décision, et deux
        # lignes voisines finissent par se contredire. La phrase reste la même sur
        # l'adresse et sur le nom d'hôte, d'où des libellés distincts.
        if fname in ("entropy_hostname", "entropy_url"):
            valeur = f"{fval:.2f}".replace(".", ",")
            quoi = "adresse entière" if fname == "entropy_url" else "nom d'hôte"
            if fval >= 3.9:
                return (f"Variété des caractères ({quoi}) : {valeur} bits par caractère, "
                        "au-dessus de 3,90, un niveau qui ressemble à une chaîne tirée au hasard.")
            return (f"Variété des caractères ({quoi}) : {valeur} bits par caractère, "
                    "sous le seuil de 3,90, un niveau proche du langage naturel.")

        if fname in ("digit_ratio_hostname", "digit_ratio_url"):
            quoi = "adresse" if fname == "digit_ratio_url" else "nom d'hôte"
            if fval > 0.05:
                return (f"Proportion de chiffres ({quoi}) : {pct_fr(fval)}, au-dessus de "
                        "5 %, une proportion fréquente dans les domaines générés ou les identifiants de suivi.")
            return f"Proportion de chiffres ({quoi}) : {pct_fr(fval)}, sous le seuil de 5 %."

        if fname == "has_suspicious_file_ext":
            if fval >= 1.0:
                # .php n'est pas un exécutable : c'est une page serveur, banale sur
                # un site d'entreprise. Seul le voisinage d'un mot-clé de connexion
                # en fait un signal, et la phrase doit le dire.
                if ".php" in str(anatomy.get("path", "")).lower():
                    return ("Le chemin contient une page .php accompagnée d'un mot-clé "
                            "de connexion ou d'urgence. Une page .php est banale en soi ; "
                            "c'est l'ensemble qui intrigue, pas l'extension.")
                return ("Le lien pointe vers un fichier téléchargeable à risque "
                        "(.exe, .apk, .zip, .msi) : un procédé courant pour faire "
                        "exécuter un programme à la victime.")
            return "Aucune extension de fichier suspecte dans le chemin."

        if fname == "nlp_char_ngram_score":
            if fval >= 0.55:
                return f"Le sous-modèle NLP Morphologique (TF-IDF Char N-Grams) détecte une séquence de caractères typique des kits de phishing (score = {pct_fr(fval)})."
            return f"La morphologie séquentielle des caractères de l'URL est jugée saine par la branche NLP (score = {pct_fr(fval)})."

        if fname == "is_https":
            if fval == 0.0:
                return "Absence de chiffrement HTTPS (protocole HTTP en clair), très dangereux pour la saisie d'identifiants."
            return "Protocole HTTPS présent (chiffrement du transport actif)."

        if fname == "domain_age_days":
            if not np.isnan(fval):
                if fval < 30:
                    return f"Domaine enregistré très récemment ({int(fval)} jours — Newly Observed Domain), signal majeur d'infrastructure éphémère."
                if fval < 120:
                    return f"Domaine relativement jeune ({int(fval)} jours d'existence WHOIS)."
                return f"Domaine ancien et établi ({int(fval)} jours d'existence, soit ~{fval/365:.1f} ans)."

        if fname == "has_external_form_action":
            if not np.isnan(fval):
                if fval >= 1.0:
                    return "Le code HTML de la page contient un formulaire (<form>) envoyant les mots de passe vers un domaine externe ou script tiers."
                return "Les formulaires de la page restent internes au domaine."

        if fname == "redirect_count":
            if not np.isnan(fval):
                if fval >= 2:
                    return f"Chaîne de redirections multiples ({int(fval)} sauts HTTP/JS) visant à retarder l'inspection des filtres de sécurité."
                return f"Aucune chaîne de redirection anormale ({int(fval)} saut)."

        if fname == "external_resources_ratio":
            if not np.isnan(fval):
                if fval >= 0.55:
                    return f"{pct_fr(fval, 0)} des ressources visuelles (images/CSS) sont chargées depuis un domaine externe (clonage visuel probable)."
                return f"Ratio de ressources externes modéré ({pct_fr(fval, 0)})."

        if fname == "dom_obfuscation_flags":
            if not np.isnan(fval) and fval >= 1.0:
                return f"Présence de {int(fval)} mécanisme(s) d'obfuscation DOM/JS (blocage du clic droit, iframe cachée ou script offusqué)."

        # Les longueurs et les comptes ne se lisent pas en « point rassurant » ou
        # « vigilance » : un nom d'hôte de 36 caractères est long, un autre de 10
        # est court, et c'est tout. Le sens du commentaire dépend du côté du
        # seuil de la boîte à moustaches, pas du signe de la contribution.
        SEUILS_LONGUEUR = {
            "hostname_length": 30, "url_length": 90,
            "query_length": 40, "longest_token_hostname": 22,
        }
        if fname in SEUILS_LONGUEUR and not np.isnan(fval):
            limite = SEUILS_LONGUEUR[fname]
            if fname == "longest_token_hostname":
                lecture = ("un bloc de caractères inhabituellement long" if fval >= limite
                           else "des blocs de caractères de longueur courante")
            elif fname == "query_length":
                lecture = ("une chaîne de paramètres fournie" if fval >= limite
                           else "aucun paramètre dans l'adresse" if fval == 0
                           else "une chaîne de paramètres courte")
            elif fname == "url_length":
                lecture = ("une adresse nettement plus longue que la moyenne" if fval >= limite
                           else "une adresse de longueur courante")
            else:
                lecture = (f"un nom d'hôte long ({int(fval)} caractères)" if fval >= limite
                           else f"un nom d'hôte court ({int(fval)} caractères, la longueur d'un domaine ordinaire)")
            libelle = str(FEATURE_META_BY_NAME.get(fname, {"label_fr": fname})["label_fr"]).split("(")[0].strip()
            if "caractères" in lecture:
                return f"{libelle} : {lecture}."
            return f"{libelle} : {int(fval)} caractères, {lecture}."

        meta = FEATURE_META_BY_NAME.get(fname, {"label_fr": fname, "unit": ""})
        label = str(meta["label_fr"]).split("(")[0].strip()
        if np.isnan(fval):
            return f"{label} : non mesuré pour une adresse seule."
        unit = str(meta.get("unit", "")).strip()
        if unit in ("car.", "car"):
            val_str, unit = f"{int(fval)}", ("caractères" if fval > 1 else "caractère")
        elif unit in ("niveau", "niveaux"):
            val_str, unit = f"{int(fval)}", ("niveaux" if fval > 1 else "niveau")
        elif unit in ("ratio", "%"):
            # un ratio se lit en pourcentage : « Ratio de chiffres : 0.1018 » ne veut rien dire
            pct = fval * 100 if fval <= 1.0 else fval
            val_str, unit = f"{pct:.1f}".replace(".", ","), "%"
        elif fval >= 1000:
            val_str, unit = f"{int(round(fval)):,}".replace(",", " "), ""
        else:
            val_str = f"{fval:g}"
        if unit and unit != "bool" and unit not in val_str:
            val_str = f"{val_str} {unit}".rstrip(".")
        # Le signe d'une contribution ne se traduit JAMAIS en jugement affiché.
        # « 0 occurrence, soit un détail qui pèse un peu vers le risque » contredit
        # le sens même de la valeur, et « point de vigilance » sous un verdict
        # Légitime se retourne contre le verdict. On énonce donc la valeur, puis
        # la comparaison factuelle à la valeur habituelle du corpus quand elle
        # existe ; sinon rien du tout. L'orientation du modèle reste lisible dans
        # l'onglet « Version analyste », pas ici.
        if fname in HABITUDES_CORPUS:
            reel, textes = HABITUDES_CORPUS[fname]
            try:
                actuel = float(fval)
            except (TypeError, ValueError):
                actuel = float("nan")
            if not np.isnan(actuel):
                reel_txt = f"{reel * 100:.0f}" if unit == "%" else f"{reel:g}"
                if abs(actuel - reel) < 1e-9:
                    texte = textes[1]
                else:
                    texte = textes[2] if actuel > reel else textes[0]
                return f"{label} : {val_str}. {texte.format(reel=reel_txt, pct=reel_txt)}"
        return f"{label} : {val_str}."

    def _classify_attack_taxonomy(
        self,
        features: Dict[str, float],
        anatomy: Dict[str, Any],
        risk_prob: float,
    ) -> List[Dict[str, str]]:
        """Identifie les signatures d'attaque MITRE / SOC présentes sur l'URL."""
        if risk_prob < 0.30:
            return [
                {
                    "code": "BENIGN_TRAFFIC",
                    "title": "Trafic Web Légitime",
                    "severity": "safe",
                    "description": "Aucun vecteur d'usurpation ou d'évasion syntaxique significatif n'a été relevé.",
                }
            ]

        signatures = []
        brand_info = anatomy.get("brand_analysis", {})

        if features.get("has_punycode_or_homograph", 0) >= 1.0:
            signatures.append({
                "code": "T1583.001-IDN",
                "title": "Attaque Homographe IDN / Punycode",
                "severity": "critical",
                "description": "Imitation visuelle d'une marque par substitution d'alphabet Unicode (Punycode 'xn--').",
            })

        if features.get("min_brand_levenshtein_dist", 1.0) <= 0.30 and not brand_info.get("is_official_brand"):
            b_name = (brand_info.get("typosquatted_brand") or "Marque connue").upper()
            signatures.append({
                "code": "T1583.001-TYPO",
                "title": f"Typosquatting / Imitation de Marque ({b_name})",
                "severity": "critical",
                "description": f"Domaine enregistré avec une altération orthographique ou Leet-speak imitant {b_name}.",
            })

        if features.get("brand_in_subdomain_or_path", 0) >= 1.0:
            b_name = (brand_info.get("impersonated_brand") or "Marque connue").upper()
            signatures.append({
                "code": "T1566.002-SPOOF",
                "title": f"Usurpation de Marque en Sous-domaine / Chemin ({b_name})",
                "severity": "critical",
                "description": f"Insertion du nom '{b_name}' dans le sous-domaine ou l'arborescence d'un domaine tiers non affilié.",
            })

        if features.get("has_ip_address", 0) >= 1.0 or features.get("has_non_standard_port", 0) >= 1.0:
            signatures.append({
                "code": "T1583.003-RAW-INFRA",
                "title": "Hébergement sur IP Brute / Port Non-Standard",
                "severity": "critical",
                "description": "Serveur de collecte exposé directement par son adresse IP ou un port inhabituel sans domaine corporatif.",
            })

        if features.get("is_free_hosting_or_tunnel", 0) >= 1.0:
            signatures.append({
                "code": "T1583.006-TUNNEL",
                "title": "Détournement d'Hébergeur Gratuit / Tunnel Cloud",
                "severity": "high",
                "description": "Utilisation d'une plateforme PaaS gratuite, d'un tunnel inverse (Ngrok/Cloudflare) ou d'un DNS dynamique.",
            })

        if (
            features.get("has_at_symbol", 0) >= 1.0
            or features.get("has_double_slash_path", 0) >= 1.0
            or features.get("is_url_shortener", 0) >= 1.0
        ):
            signatures.append({
                "code": "T1027-OBFUSC-REDIRECT",
                "title": "Redirection Ouverte / Obfuscation d'URL",
                "severity": "high",
                "description": "Masquage de l'URL finale par redirection imbriquée, symbole '@' ou raccourcisseur de lien.",
            })

        if features.get("num_slashes", 0) >= 5 and features.get("has_suspicious_file_ext", 0) >= 1.0:
            signatures.append({
                "code": "T1584.001-COMPROMISED-CMS",
                "title": "Serveur Web Compromis / Kit de Phishing Profond",
                "severity": "high",
                "description": "Arborescence profonde hébergeant un script de phishing (souvent un site WordPress/CMS piraté).",
            })

        if features.get("entropy_hostname", 0) >= 3.85 and features.get("vowel_consonant_ratio", 0.5) < 0.35:
            signatures.append({
                "code": "T1568.002-DGA",
                "title": "Domaine Généré Algorithmiquement (DGA) / Haute Entropie",
                "severity": "high",
                "description": "Nom d'hôte présentant une distribution aléatoire de caractères et un faible ratio voyelles/consonnes typique des DGA.",
            })

        if not np.isnan(features.get("has_external_form_action", np.nan)) and features.get("has_external_form_action", 0) >= 1.0:
            signatures.append({
                "code": "T1056.003-DOM-HARVEST",
                "title": "Exfiltration d'Identifiants par Formulaire DOM Externe",
                "severity": "critical",
                "description": "Formulaire d'authentification HTML soumettant les données vers un serveur externe à l'hôte affiché.",
            })

        if not signatures:
            signatures.append({
                "code": "T1566.002-GENERIC-PHISH",
                "title": "Anomalie Multi-Factorielle d'Ingénierie Sociale",
                "severity": "medium" if risk_prob < 0.70 else "high",
                "description": "Combinaison suspecte de caractéristiques lexicales, de TLD à risque et de mots-clés d'authentification.",
            })

        return signatures

    @staticmethod
    def _build_contradiction(contributions: List[Dict[str, Any]], verdict_level: str) -> Dict[str, Any]:
        """Ce qui pousse vers l'alerte contre ce qui retient, sans se répéter.

        La conclusion dépend du verdict, jamais d'une phrase figée : sous une
        alerte, la confrontation explique *pourquoi elle est si haute* ; sur un
        lien sain, *pourquoi il reste sain* ; en zone grise, *pourquoi elle
        n'arrive pas à trancher*. Une phrase codée en dur se contredisait dès
        qu'une URL passait de « probable » à « zone grise ».
        """
        # deux indicateurs qui disent la même chose : on ne garde que le plus lourd
        redondants = {"tranco_rank": "domain_in_top_tranco"}
        pousse, retient = [], []
        vus: set[str] = set()
        for c in sorted(contributions, key=lambda x: -abs(x.get("shap_log_odds", 0.0))):
            nom = c.get("feature")
            if c.get("value") is None or nom in redondants:
                continue
            famille = (c.get("family") or "").split(" ")[0]
            # deux premiers signes cités quoi qu'il arrive : ce sont ceux qui ont
            # décidé. Au-delà, on impose une famille différente pour éviter les
            # trois variantes de « le domaine est connu ».
            deja = len(pousse) + len(retient)
            if famille in vus and deja >= 2:
                continue
            if c.get("shap_log_odds", 0.0) > 0.05 and len(pousse) < 3:
                pousse.append({"feature": nom, "phrase": c.get("narrative_fr", "")})
                vus.add(famille)
            elif c.get("shap_log_odds", 0.0) < -0.05 and len(retient) < 3:
                retient.append({"feature": nom, "phrase": c.get("narrative_fr", "")})
                vus.add(famille)
            if len(pousse) >= 3 and len(retient) >= 3:
                break

        if verdict_level in ("critical", "high"):
            ton = "pousse"
            conclusion = "Ce sont ces signes qui portent le verdict."
        elif verdict_level in ("safe", "legit"):
            ton = "retient"
            conclusion = "Rien ne vient contredire ces points : le lien reste sain."
        else:
            ton = "duel"
            conclusion = "Ni l'un ni l'autre ne l'emporte : d'où la zone grise."
        return {"pousse": pousse, "retient": retient, "ton": ton,
                "verdict_level": verdict_level, "conclusion": conclusion}

    # Côté factuel d'une valeur, indépendamment du signe de la contribution.
    # Sert à ne jamais afficher « chemin de 0 caractère, ce qui reste court »
    # dans « ce qui pousse vers l'alerte ». Le modèle peut donner un poids
    # positif à une valeur rassurante (domaines mal classés, longueurs) : la
    # liste affichée doit rester cohérente avec ce qu'elle dit.
    SEUILS_LISIBLES = {
        "path_length": ("max", 15), "query_length": ("max", 40),
        "hostname_length": ("max", 30), "url_length": ("max", 90),
        "longest_token_hostname": ("max", 22),
        "num_hyphens_hostname": ("max", 2), "num_underscores": ("max", 0),
        "subdomain_depth": ("max", 2), "num_slashes": ("max", 5),
        "digit_ratio_url": ("max", 0.05), "digit_ratio_hostname": ("max", 0.05),
        "special_char_ratio": ("max", 0.30), "uppercase_ratio": ("max", 0.30),
        "entropy_url": ("max", 3.9), "entropy_hostname": ("max", 3.9),
        "has_ip_address": ("max", 0), "is_https": ("min", 1.0),
        "has_at_symbol": ("max", 0), "has_double_slash_path": ("max", 0),
        "is_url_shortener": ("max", 0), "is_suspicious_tld": ("max", 0),
        "is_free_hosting_or_tunnel": ("max", 0), "has_suspicious_file_ext": ("max", 0),
        "has_punycode_or_homograph": ("max", 0), "has_non_standard_port": ("max", 0),
        "sensitive_words_count": ("max", 2), "brand_in_subdomain_or_path": ("max", 0),
        "brand_left_of_domain": ("max", 0), "brand_on_unknown_domain": ("max", 0),
        "domain_in_top_tranco": ("min", 1.0), "tranco_rank": ("max", 1_500_000),
        "min_brand_levenshtein_dist": ("min", 0.30),
        "num_dots": ("max", 2), "num_query_params": ("max", 1),
        # aucun sous-domaine rattaché à un domaine établi : côté rassurant
        "subdomain_of_known_domain": ("max", 0),
    }

    def _evidential_side(self, feature: str, value: Any) -> str | None:
        """« risque », « benin », ou None quand la valeur ne tranche pas."""
        if feature not in self.SEUILS_LISIBLES or value is None:
            return None
        try:
            v = float(value)
        except (TypeError, ValueError):
            return None
        if v != v:  # NaN : non mesuré
            return None
        sens, seuil = self.SEUILS_LISIBLES[feature]
        if sens == "max":
            return "risque" if v > seuil else "benin"
        return "risque" if v < seuil else "benin"

    # Version courte et factuelle d'une liste de contributions : sert quand un
    # garde-fou change le verdict APRÈS le calcul du modèle. La liste « ce qui
    # pousse vers l'alerte » du modèle ne peut pas rester affichée telle quelle
    # sous un verdict qu'elle contredit (nom d'hôte « court », « moins de points
    # que d'ordinaire » sous « Probablement piégé »).
    def _factual_reasons(self, contributions: List[Dict[str, Any]], limit: int = 3) -> List[Dict[str, Any]]:
        out = []
        for c in contributions[:limit]:
            texte = c.get("narrative_fr", "")
            texte = texte.split(" : ", 1)[1] if " : " in texte else texte
            texte = texte[0].upper() + texte[1:] if texte else texte
            out.append({"label_fr": c.get("label_fr", ""), "narrative_fr": texte,
                        "feature": c.get("feature", ""), "evidence_side": "risque"})
        return out

    def _guard_reasons(self, playbook: Dict[str, Any], url: str,
                       contributions: List[Dict[str, Any]],
                       features_dict: Dict[str, float],
                       anatomy: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Raisons lisibles quand le verdict vient d'un garde-fou, pas du modèle."""
        raisons: List[Dict[str, Any]] = []
        from src.serving import deception_of_known_brand, hosted_on_platform
        marque = anatomy.get("brand_analysis", {}).get("detected_brand") or ""
        domaine = anatomy.get("registered_domain") or anatomy.get("domain") or ""
        if deception_of_known_brand(url):
            if marque:
                raisons.append({
                    "feature": "brand_usurpation", "evidence_side": "risque",
                    "label_fr": "Marque dans l'adresse",
                    "narrative_fr": (f"Une marque connue apparaît dans l'adresse, alors que le "
                                     f"domaine enregistré est « {domaine} » : ce n'est pas le site "
                                     "officiel de la marque.")})
            else:
                raisons.append({
                    "feature": "brand_usurpation", "evidence_side": "risque",
                    "label_fr": "Nom de domaine trompeur",
                    "narrative_fr": (f"Le domaine enregistré est « {domaine} », un nom qui imite "
                                     "celui d'un service connu, sans lui appartenir.")})
        if hosted_on_platform(url):
            raisons.append({
                "feature": "hosted_platform", "evidence_side": "risque",
                "label_fr": "Hébergement grand public",
                "narrative_fr": ("La page est hébergée sur une plateforme grand public : "
                                 "n'importe qui peut y publier un formulaire.")})
        # un ou deux repères factuels pour ne pas laisser le lecteur sans mesure
        for feat in ("num_hyphens_hostname", "is_suspicious_tld", "has_ip_address",
                     "sensitive_words_count", "subdomain_depth", "has_suspicious_file_ext"):
            if len(raisons) >= 3:
                break
            if feat == "num_hyphens_hostname" and features_dict.get(feat, 0) >= 2:
                raisons.append({"feature": feat, "evidence_side": "risque", "label_fr": "Tirets dans le nom d'hôte",
                                "narrative_fr": (f"Le nom d'hôte contient {int(features_dict[feat])} "
                                                 "tirets, une habitude des adresses fabriquées.")})
            elif feat == "is_suspicious_tld" and features_dict.get(feat, 0) >= 1:
                raisons.append({"feature": feat, "evidence_side": "risque", "label_fr": "Extension à risque",
                                "narrative_fr": ("L'extension du domaine fait partie de celles "
                                                 "qu'utilisent le plus les campagnes de phishing.")})
            elif feat == "has_ip_address" and features_dict.get(feat, 0) >= 1:
                raisons.append({"feature": feat, "evidence_side": "risque", "label_fr": "Adresse IP brute",
                                "narrative_fr": ("Le lien pointe vers une adresse IP et non vers "
                                                 "un nom de domaine.")})
            elif feat == "sensitive_words_count" and features_dict.get(feat, 0) >= 1:
                raisons.append({"feature": feat, "evidence_side": "risque", "label_fr": "Mots de connexion",
                                "narrative_fr": (f"L'adresse contient "
                                                 f"{int(features_dict[feat])} mot(s) d'urgence ou "
                                                 "de connexion.")})
            elif feat == "subdomain_depth" and features_dict.get(feat, 0) >= 2:
                raisons.append({"feature": feat, "evidence_side": "risque", "label_fr": "Sous-domaines empilés",
                                "narrative_fr": (f"L'adresse empile {int(features_dict[feat])} "
                                                 "niveaux de sous-domaines.")})
            elif feat == "has_suspicious_file_ext" and features_dict.get(feat, 0) >= 1:
                raisons.append({"feature": feat, "evidence_side": "risque", "label_fr": "Fichier téléchargeable",
                                "narrative_fr": ("Le lien mène à un fichier téléchargeable "
                                                 "(.exe, .apk, .zip, .msi).")})
        if not raisons:  # filet : jamais de bloc vide
            raisons = self._factual_reasons(contributions, 2)
        return raisons[:3]

    def _build_soc_playbook(self, risk_score_pct: float, signatures: List[Dict[str, str]]) -> Dict[str, Any]:
        """Génère le verdict opérationnel et les recommandations d'action pour l'analyste SOC."""
        if risk_score_pct >= 85.0:
            return {
                "verdict": "PHISHING CRITIQUE",
                "level": "critical",
                "badge_color": "#ef4444",
                "summary": "Menace avérée, très haute confiance : ne pas ouvrir ce lien.",
                "actions": [
                    "N'ouvrez pas le lien et n'y saisissez aucun identifiant.",
                    "Bloquez le domaine pour tout le réseau : passerelle web, pare-feu et serveur DNS.",
                    "Vérifiez si quelqu'un a déjà cliqué, puis révoquez ses sessions et faites changer son mot de passe.",
                    "Signalez le lien à votre équipe de sécurité pour qu'elle le bloque partout.",
                ],
                "actions_expert": [
                    "Bloquer le domaine et l'URL sur le proxy web (SWG), le pare-feu et le résolveur DNS d'entreprise.",
                    "Lancer une requête de threat hunting dans le SIEM / EDR sur les postes ayant résolu le domaine.",
                    "Révoquer les sessions SSO/OAuth et réinitialiser les identifiants des comptes exposés.",
                    "Extraire les IOCs (domaine, IP, empreinte TLS) et les pousser vers MISP / la plateforme de renseignement.",
                ],
            }
        if risk_score_pct >= 60.0:
            return {
                "verdict": "PHISHING PROBABLE",
                "level": "high",
                "badge_color": "#f97316",
                "summary": "Faisceau d'indices inquiétants, sans certitude : traiter le lien comme suspect.",
                "actions": [
                    "N'ouvrez pas le lien : demandez confirmation par un autre canal à l'expéditeur.",
                    "Bloquez l'adresse à titre préventif, ou ouvrez-la dans un navigateur isolé.",
                    "Retirez les courriels qui contiennent ce lien de la boîte des destinataires.",
                ],
                "actions_expert": [
                    "Placer l'URL en liste de blocage préventif ou imposer une isolation de navigateur (RBI).",
                    "Soumettre l'URL à une sandbox dynamique pour capturer le DOM et la chaîne de redirection.",
                    "Mettre en quarantaine les courriels contenant ce lien dans la passerelle de messagerie (SEG).",
                ],
            }
        if risk_score_pct >= 30.0:
            return {
                "verdict": "SUSPECT / ZONE GRISE",
                "level": "medium",
                "badge_color": "#eab308",
                "summary": "Signaux contradictoires : ni bénin, ni franchement hostile. À vérifier.",
                "actions": [
                    "Ne saisissez rien sur ce site tant que son origine n'est pas confirmée.",
                    "Vérifiez depuis quand le domaine existe et à qui il appartient.",
                    "Prévenez l'expéditeur du lien, par un autre canal, que son adresse est douteuse.",
                ],
                "actions_expert": [
                    "Vérifier l'âge WHOIS du domaine et le propriétaire du certificat TLS.",
                    "Afficher une bannière d'avertissement avant d'autoriser la navigation.",
                    "Conserver les journaux d'accès HTTP sous surveillance pendant 7 jours.",
                ],
            }
        return {
            "verdict": "LÉGITIME",
            "level": "safe",
            "badge_color": "#10b981",
            "summary": "Rien d'anormal : structure et réputation conformes à un service légitime.",
            "actions": [
                "Aucun blocage nécessaire : le lien peut être ouvert.",
                "Restez prudent malgré tout : ne saisissez un mot de passe que si vous êtes à l'origine de la visite.",
            ],
            "actions_expert": [
                "Aucune action de blocage requise.",
                "En cas de faux positif récurrent, ajouter le domaine enregistré à la liste blanche métier.",
            ],
        }


    # ------------------------------------------------------------------
    # Vues analytiques : repères, chronologie, infrastructure
    # ------------------------------------------------------------------
    def _benchmark_reference(self) -> Dict[str, float]:
        """Repères de lecture du modèle, tous mesurés dans le dépôt.

        Aucun de ces chiffres ne sort d'un rapport externe : ils viennent de
        `models/evaluation_metrics.json` (test aveugle) et de la mesure extérieure
        de `models/external_evaluation.json`. Les valeurs de littérature qui
        figuraient ici auparavant (96 % de détection, 4 % de fausses alertes)
        n'étaient mesurées nulle part et contredisaient le rapport.
        """
        repo = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        ref: Dict[str, float] = {}
        try:
            servi = json.loads((repo / "models" / "serving_evaluation.json").read_text(encoding="utf-8"))
            externe = json.loads((repo / "models" / "external_evaluation.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        aveugle = servi.get("external_blind_test") or {}
        if aveugle:
            ref["f1_test_aveugle"] = round(float(aveugle.get("f1_score", 0.0)), 4)
            ref["fausses_alertes_test_aveugle_pct"] = round(
                100 * float(aveugle.get("false_positive_rate", 0.0)), 2)
        pt = externe.get("phishtank") or {}
        tr = externe.get("tranco_top10000") or {}
        if pt.get("detecte_pct") is not None:
            ref["rappel_externe_phishtank_pct"] = pt["detecte_pct"]
        if tr.get("detecte_pct") is not None:
            ref["fausses_alertes_externe_top10k_pct"] = tr["detecte_pct"]
        if externe.get("auc_externe"):
            ref["auc_externe"] = externe["auc_externe"]
        ref["source"] = "models/serving_evaluation.json, models/external_evaluation.json"
        return ref

    def _build_timeline(self, dynamic_context, is_static_mode, t_marks, signatures,
                        risk_score, elapsed_ms) -> list:
        """Chronologie réelle : minutage de l'analyse + ce que le lien déclenche côté site."""
        out = [{"kind": "analysis", "at_ms": m["at_ms"], "label": m["step"]} for m in t_marks]
        ctx = dynamic_context or {}
        hops = []
        if not is_static_mode:
            rc = ctx.get("redirect_count")
            if rc:
                hops = []
                for i in range(int(rc)):
                    hops.append({"kind": "redirect", "at_ms": None,
                                 "label": f"Redirection {i + 1}",
                                 "detail": "chaîne fournie par l'inspection réseau"})
            if ctx.get("has_cross_domain_redirect"):
                hops.append({"kind": "redirect", "at_ms": None,
                             "label": "Changement de domaine",
                             "detail": "le domaine de destination diffère de celui du lien"})
            if ctx.get("has_external_form_action"):
                hops.append({"kind": "form", "at_ms": None,
                             "label": "Formulaire envoyé vers un tiers",
                             "detail": "les identifiants partent vers un autre domaine"})
            if ctx.get("dom_obfuscation_flags"):
                hops.append({"kind": "obfuscation", "at_ms": None,
                             "label": "Code de page obfusqué",
                             "detail": "JavaScript volontairement illisible"})
        out += hops
        if risk_score >= 50:
            out.append({"kind": "verdict", "at_ms": round(elapsed_ms, 1),
                        "label": "Verdict rendu", "detail": f"risque {risk_score:.0f}/100"})
        else:
            out.append({"kind": "verdict", "at_ms": round(elapsed_ms, 1),
                        "label": "Verdict rendu", "detail": f"risque {risk_score:.0f}/100"})
        return out

    def _build_infrastructure(self, url: str, anatomy: Dict[str, Any]) -> Dict[str, Any]:
        """Chaîne d'infrastructure : URL → hôte → domaine → extension, puis
        domaine → IP → serveur (pays, opérateur, ASN) quand la résolution est possible.

        La résolution est réelle mais bornée : seul le domaine enregistré est résolu,
        aucune page n'est téléchargée, et le module se met en cache 24 h. Si le domaine
        ne répond pas (fréquent pour un lien de phishing déjà démantelé), on l'écrit
        au lieu d'inventer une localisation.
        """
        host = anatomy.get("hostname") or ""
        domain = anatomy.get("registrable_domain") or host
        tld = (anatomy.get("tld") or "").lower()
        subdomain = anatomy.get("subdomain") or ""
        brand_info = anatomy.get("brand_analysis") or {}

        nodes: list[dict] = [
            {"id": "url", "type": "url", "label": anatomy.get("normalized_url") or url},
            {"id": f"host:{host}", "type": "host", "label": host},
            {"id": f"dom:{domain}", "type": "domain", "label": domain},
        ]
        links: list[dict] = [
            {"source": "url", "target": f"host:{host}", "rel": "hébergé sur"},
            {"source": f"host:{host}", "target": f"dom:{domain}", "rel": "appartient à"},
        ]
        for part in [p for p in subdomain.split(".") if p][:4]:
            nodes.append({"id": f"sub:{part}", "type": "subdomain", "label": part})
            links.append({"source": f"host:{host}", "target": f"sub:{part}",
                          "rel": "sous-domaine"})
        if tld:
            nodes.append({"id": f"tld:{tld}", "type": "tld", "label": "." + tld})
            links.append({"source": f"dom:{domain}", "target": f"tld:{tld}",
                          "rel": "extension"})
        target_brand = brand_info.get("impersonated_brand") or brand_info.get("typosquatted_brand")
        if target_brand:
            nodes.append({"id": f"brand:{target_brand}", "type": "brand",
                          "label": target_brand})
            links.append({"source": f"dom:{domain}", "target": f"brand:{target_brand}",
                          "rel": "imite la marque"})

        net = {"resolved": False, "reason": "non interrogé"}
        try:
            from src import infrastructure as infra
            net = infra.lookup(domain)
        except Exception:
            net = {"resolved": False, "reason": "module indisponible"}

        if net.get("resolved"):
            ip_node = f"ip:{net['ip']}"
            nodes.append({"id": ip_node, "type": "ip", "label": net["ip"]})
            links.append({"source": f"dom:{domain}", "target": ip_node, "rel": "résolution DNS"})
            server_label = net.get("org") or net.get("country") or "serveur"
            nodes.append({"id": "server", "type": "server",
                          "label": server_label,
                          "country": net.get("country"),
                          "country_code": net.get("country_code"),
                          "city": net.get("city"),
                          "asn": net.get("asn")})
            links.append({"source": ip_node, "target": "server", "rel": "hébergé chez"})

        return {
            "nodes": nodes,
            "links": links,
            "network": {
                "resolved": bool(net.get("resolved")),
                "ip": net.get("ip"),
                "country": net.get("country"),
                "country_code": net.get("country_code"),
                "city": net.get("city"),
                "org": net.get("org"),
                "asn": net.get("asn"),
                "lat": net.get("lat"),
                "lon": net.get("lon"),
                "cached": bool(net.get("cached")),
                "reason": net.get("reason"),
            },
            "method": ("résolution DNS du seul domaine enregistré + géolocalisation de l'IP "
                       "(ip-api.com), sans jamais télécharger la page ; cache 24 h"),
        }

    def analyze_url(
        self,
        url: str,
        dynamic_context: Optional[Dict[str, Any]] = None,
        top_k_shap: int = 12,
    ) -> Dict[str, Any]:
        """
        Analyse complète d'une URL avec inférence multi-modèles et explicabilité XAI à 3 niveaux.
        """
        t0 = time.perf_counter()
        t_marks: list[dict] = []

        def _mark(label: str) -> None:
            t_marks.append({"step": label,
                            "at_ms": round((time.perf_counter() - t0) * 1000, 2)})

        # 1. Branche NLP Morphologique (Char N-Grams)
        morph_text = morph_text_for_model(url)
        nlp_prob = float(self.nlp_branch.predict_proba([morph_text])[0, 1])

        # 2. Extraction des 43 features et de l'anatomie spatiale
        _mark("Lecture lexicale du texte")
        features_dict = extract_url_features(url=url, dynamic_context=dynamic_context, nlp_score=nlp_prob)
        anatomy = decompose_url_anatomy(url=url)
        _mark("Extraction des 47 indices")

        X_row = pd.DataFrame([features_dict])[FEATURE_NAMES]
        # Colonnes attendues par l'arbre (42 indices bruts en mode empilement :
        # le score NLP est un second avis indépendant, pas une variable de l'arbre)
        try:
            self.feature_names_model = list(self.xgb_model.get_booster().feature_names)
        except Exception:
            self.feature_names_model = list(FEATURE_NAMES)
        X_tree = X_row[self.feature_names_model]

        # 3. Inférence Modèle Principal (XGBoost) & Consensus Multi-Modèles
        xgb_raw = float(self.xgb_model.predict_proba(X_tree)[0, 1])
        if self.mode_empile:
            # Empilement calibré : mélange log-odds de l'arbre (entraîné sans le score NLP)
            # et du score NLP indépendant, recalibré par régression logistique.
            eps = 1e-6
            lg_tree = np.log(max(min(xgb_raw, 1 - eps), eps) /
                             max(min(1 - xgb_raw, 1 - eps), eps))
            lg_nlp = np.log(max(min(nlp_prob, 1 - eps), eps) /
                            max(min(1 - nlp_prob, 1 - eps), eps))
            from src.serving import host_facts, lexical_gate
            _rang, _officiel = host_facts(url)
            z = (self.coef_tree * lg_tree
                 + self.coef_nlp * lg_nlp * lexical_gate(lg_tree, _rang, _officiel)
                 + self.biais)
            xgb_prob = float(1.0 / (1.0 + np.exp(-z)))
        else:
            xgb_prob = xgb_raw
        lgbm_prob = float(self.lgbm_model.predict_proba(X_tree)[0, 1])
        rf_prob = float(self.rf_model.predict_proba(X_row.fillna(self.train_medians))[0, 1])

        _mark("Inférence des modèles")
        risk_score_pct = round(xgb_prob * 100.0, 2)
        is_static_mode = dynamic_context is None or all(v is None for v in dynamic_context.values())

        # 4. Niveau 1 XAI : Calcul exact des valeurs TreeSHAP
        shap_matrix = self.tree_explainer.shap_values(X_tree)
        _mark("Attribution SHAP")
        shap_vals = np.atleast_2d(shap_matrix)[0]
        total_log_odds = float(self.base_value + np.sum(shap_vals))

        # Construction de la liste détaillée des contributions SHAP
        all_contributions = []
        total_abs_shap = float(np.sum(np.abs(shap_vals))) or 1.0

        family_net_shap: Dict[str, float] = {}
        family_abs_shap: Dict[str, float] = {}

        for idx, fname in enumerate(self.feature_names_model):
            meta = FEATURE_META_BY_NAME[fname]
            fval = float(features_dict[fname])
            sval = float(shap_vals[idx])
            fam = meta["family"]

            family_net_shap[fam] = family_net_shap.get(fam, 0.0) + sval
            family_abs_shap[fam] = family_abs_shap.get(fam, 0.0) + abs(sval)

            # Si on est en mode statique et que la feature est dynamique (NaN), on l'indique clairement
            is_nan_val = bool(np.isnan(fval))

            all_contributions.append({
                "feature": fname,
                "label_fr": meta["label_fr"],
                "family": fam,
                "is_dynamic": meta["is_dynamic"],
                "value": None if is_nan_val else round(fval, 4),
                "display_value": "Non inspecté (Statique)" if is_nan_val else f"{round(fval, 3):g}",
                "unit": meta["unit"],
                "shap_log_odds": round(sval, 4),
                "abs_shap": round(abs(sval), 4),
                "relative_weight_pct": round((abs(sval) / total_abs_shap) * 100.0, 1),
                "direction": "phishing" if sval > 0 else "legitimate",
                # la phrase définitive est réécrite plus bas, une fois le verdict connu
                "narrative_fr": self._translate_feature_to_soc_narrative(fname, fval, sval, anatomy),
            })

        # En mode statique pur, on privilégie l'affichage des features réellement observées (non-NaN) dans le top XAI
        observed_contributions = [c for c in all_contributions if c["value"] is not None]
        observed_contributions.sort(key=lambda x: x["abs_shap"], reverse=True)

        top_contributions = observed_contributions[:top_k_shap]
        # Une contribution positive dont la valeur est du côté rassurant du seuil
        # (« chemin court », « moins de 5 % de chiffres ») n'a rien à faire dans
        # « ce qui pousse vers l'alerte » : le lecteur lirait une phrase qui
        # contredit le titre de sa propre liste. On filtre par le sens de la
        # valeur, pas par le signe du modèle.
        def _cohérent(c: Dict[str, Any], sens_attendu: str) -> bool:
            cote = self._evidential_side(c["feature"], c.get("value"))
            return cote is None or cote == sens_attendu

        positifs = [c for c in observed_contributions if c["shap_log_odds"] > 0.02]
        negatifs = [c for c in observed_contributions if c["shap_log_odds"] < -0.02]
        # Aucun repli sur les contributions incohérentes : une liste vide est une
        # information (« aucun indice de forme ne joue contre ce lien »), que
        # l'interface sait nommer. La remplir de mesures rassurantes serait pire.
        positive_risk_factors = [c for c in positifs if _cohérent(c, "risque")][:6]
        negative_safe_factors = [c for c in negatifs if _cohérent(c, "benin")][:6]

        # Synthèse SHAP par famille sur cette URL
        family_breakdown = []
        for fam, abs_s in sorted(family_abs_shap.items(), key=lambda kv: kv[1], reverse=True):
            family_breakdown.append({
                "family": fam,
                "net_shap": round(family_net_shap[fam], 4),
                "abs_shap": round(abs_s, 4),
                "share_pct": round((abs_s / total_abs_shap) * 100.0, 1),
            })

        # 5. Niveau 3 XAI : Signatures d'attaque, avertissements contextuels & Playbook SOC
        signatures = self._classify_attack_taxonomy(features_dict, anatomy, xgb_prob)
        playbook = self._build_soc_playbook(risk_score_pct, signatures)

        # Les phrases ont été écrites avant que le verdict existe : une phrase qui
        # parle de « vigilance » sous un verdict LÉGITIME se contredirait. On les
        # réécrit maintenant que le niveau est connu.
        for c in all_contributions:
            c["narrative_fr"] = self._translate_feature_to_soc_narrative(
                c["feature"], features_dict.get(c["feature"], float("nan")),
                c["shap_log_odds"], anatomy, verdict_level=playbook["level"],
                features_dict=features_dict)
        # Le côté factuel de chaque valeur (« risque » ou « benin », d'après le
        # seuil, jamais d'après le signe du modèle) : l'interface s'en sert pour
        # composer ses trois raisons sans jamais citer une mesure rassurante
        # sous le titre « pourquoi cette alerte ».
        for c in all_contributions:
            c["evidence_side"] = self._evidential_side(c["feature"], c.get("value"))

        # Les listes « ce qui pousse » / « ce qui retient » portent les phrases
        # d'avant réécriture : sans ce recalcul, l'ancien « point de vigilance »
        # restait affiché sous un verdict Légitime.
        for liste in (positive_risk_factors, negative_safe_factors):
            for c in liste:
                c["narrative_fr"] = self._translate_feature_to_soc_narrative(
                    c["feature"], features_dict.get(c["feature"], float("nan")),
                    c["shap_log_odds"], anatomy, verdict_level=playbook["level"],
                    features_dict=features_dict)

        # Garde-fou « sous-domaine trompeur » : une marque connue logée dans le
        # sous-domaine ou le chemin d'un domaine qui ne lui appartient pas.
        # Le modèle lexical le voit mal quand le domaine hébergeur est célèbre ;
        # on l'impose, et on l'annonce dans le verdict.
        from src.serving import hosted_on_platform, deception_of_known_brand
        trompeur = deception_of_known_brand(url)
        if trompeur and playbook["level"] in ("safe", "medium"):
            playbook = dict(playbook)
            playbook.update({
                "verdict": "PHISHING PROBABLE",
                "level": "high",
                "badge_color": "#f97316",
                "summary": ("Une marque connue apparaît dans l'adresse, mais le domaine ne lui "
                            "appartient pas : c'est la forme la plus courante d'usurpation."),
                "actions": [
                    "N'ouvrez pas le lien et n'y saisissez aucun identifiant.",
                    "Passez par l'application ou le site officiel de la marque pour vérifier votre compte.",
                    "Signalez le lien à l'équipe de sécurité ou à l'organisme usurpé.",
                ],
            })
            risk_score_pct = max(risk_score_pct, 60.0)
            raisons_garde_fou = self._guard_reasons(playbook, url, all_contributions,
                                                    features_dict, anatomy)
            positive_risk_factors = raisons_garde_fou
            negative_safe_factors = self._factual_reasons(negative_safe_factors, 2)

        # Avertissement pédagogique spécial SOC : Le piège du cadenas HTTPS !
        contextual_warnings = []
        if features_dict["is_https"] == 1.0 and xgb_prob >= 0.50:
            contextual_warnings.append(
                "⚠️ Attention au cadenas : l'adresse est bien chiffrée (HTTPS), et le modèle la juge pourtant "
                "malveillante. Plus de 70 % des sites de phishing ont aujourd'hui un certificat en règle. "
                "Le cadenas garantit que la connexion est chiffrée, jamais que le site est le bon."
            )
        if anatomy["brand_analysis"]["is_official_brand"] and features_dict["has_double_slash_path"] >= 1.0:
            contextual_warnings.append(
                "⚠️ Redirection vers un tiers : le domaine principal appartient à un acteur de confiance, "
                "mais l'adresse contient un paramètre qui renvoie vers un serveur externe."
            )

        # Une page hébergée sur une plateforme grand public ne dit rien par sa
        # forme : le modèle ne voit que l'hébergeur, pas ce que l'attaquant a
        # publié dessus. On préfère l'aveu d'ignorance au faux « légitime ».
        if hosted_on_platform(url):
            contextual_warnings.append(
                "⚠️ Page hébergée sur une plateforme grand public (Google, raccourcisseur, "
                "formulaire en ligne…). La forme de l'adresse ne prouve rien : n'ouvrez le "
                "contenu que si vous connaissez déjà l'expéditeur."
            )
            if playbook["level"] == "safe":
                playbook = dict(playbook)
                playbook.update({
                    "verdict": "SUSPECT / ZONE GRISE",
                    "level": "medium",
                    "badge_color": "#ca8a04",
                    "summary": ("Adresse sur une plateforme d'hébergement : la forme est neutre, "
                                "le contenu n'a pas été inspecté. Ni sain, ni condamné."),
                    "actions": [
                        "Ne saisissez aucun identifiant avant d'avoir vérifié l'expéditeur par un autre canal.",
                        "Si le lien vient d'un courriel inattendu, traitez-le comme suspect.",
                    ],
                })
                positive_risk_factors = self._guard_reasons(playbook, url, all_contributions,
                                                           features_dict, anatomy)

        # Un domaine absent de TOUS les classements n'est pas un domaine piégé :
        # c'est un domaine inconnu. Le modèle ne peut rien en dire, et le dire
        # vaut mieux que de le condamner : la Banque Al-Maghrib ou une école
        # marocaine ne figurent dans aucun classement mondial.
        unknown_domain = features_dict.get("tranco_rank", 0) >= 1_500_000
        if unknown_domain and xgb_prob < 0.97:
            reputation = "inconnu"
        elif features_dict.get("tranco_rank", 0) <= 200_000:
            reputation = "établi"
        else:
            reputation = "peu classé"

        # la confrontation se calcule sur le verdict DÉFINITIF, garde-fous compris :
        # une marque usurpée ou une page hébergée change le niveau après coup
        contradiction = self._build_contradiction(all_contributions, playbook["level"])

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return {
            "url": url,
            "domain_reputation": reputation,
            "analysis_mode": "Mode Statique Rapide (URL seule)" if is_static_mode else "Mode Inspection Complète (URL + Réseau/DOM)",
            "latency_ms": elapsed_ms,
            "risk_score_pct": risk_score_pct,
            "prediction": int(xgb_prob >= self.decision_threshold),
            "decision_threshold": round(self.decision_threshold, 3),
            "verdict": playbook["verdict"],
            "verdict_level": playbook["level"],
            "verdict_color": playbook["badge_color"],
            "model_consensus": {
                "xgboost_pct": round(xgb_prob * 100.0, 2),
                "lightgbm_pct": round(lgbm_prob * 100.0, 2),
                "random_forest_pct": round(rf_prob * 100.0, 2),
                "nlp_char_ngram_pct": round(nlp_prob * 100.0, 2),
            },
            "shap_explanation": {
                "explains": ("arbre XGBoost seul (score NLP traité comme variable "
                             "indépendante dans le score final calibré)"
                             if self.mode_empile else "modèle complet"),
                "base_value_log_odds": round(self.base_value, 4),
                "final_log_odds": round(total_log_odds, 4),
                "top_contributions": top_contributions,
                "risk_factors_phishing": positive_risk_factors,
                "mitigating_factors_legit": negative_safe_factors,
                "family_breakdown": family_breakdown,
                "contradiction": contradiction,
                "all_features": all_contributions,
            },
            "family_scores": [
                {"family": fb["family"],
                 "score": round(min(100.0, max(0.0, 50.0 + 50.0 * fb["net_shap"])), 1),
                 "weight_pct": fb["share_pct"]}
                for fb in family_breakdown
            ],
            "benchmarks": self._benchmark_reference(),
            "timeline": self._build_timeline(dynamic_context, is_static_mode, t_marks, signatures,
                                             risk_score_pct, elapsed_ms),
            "infrastructure": self._build_infrastructure(url, anatomy),
            "url_anatomy": anatomy,
            "attack_signatures": signatures,
            "soc_playbook": playbook,
            "contextual_warnings": contextual_warnings,
            "verdict_caveat": (
                "Domaine absent de tous les classements consultés : le score "
                "reflète surtout cette absence de réputation, pas une preuve "
                "d'hostilité. À confirmer par l'origine du lien."
                if reputation == "inconnu" else None),
        }
