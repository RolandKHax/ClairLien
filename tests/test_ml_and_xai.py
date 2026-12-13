"""
Suite de tests unitaires et d'intégration pour valider l'Étape 2 :
  - Extraction des 47 indices (`src/feature_extractor.py`)
  - Décomposition anatomique et spatiale de l'URL
  - Modèle Hybride XGBoost + Branche NLP Char N-Grams
  - Explicabilité TreeSHAP exacte et Traducteur Sémantique SOC (`src/xai_explainer.py`)
"""

import unittest
import numpy as np
import pytest

from src.feature_extractor import (
    FEATURE_NAMES,
    decompose_url_anatomy,
    extract_url_features,
)
from src.xai_explainer import PhishGuardExplainer


class TestPhishGuardMLAndXAI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.explainer = PhishGuardExplainer()

    def test_feature_count_and_order(self):
        """Vérifie que les indices sont extraits dans l'ordre exact attendu."""
        feats = extract_url_features("https://www.paypal.com/signin")
        self.assertEqual(len(feats), len(FEATURE_NAMES))
        self.assertEqual(list(feats.keys()), FEATURE_NAMES)

    def test_authority_offset_only_on_unknown_domain(self):
        """La marque à gauche d'un domaine INCONNU est une usurpation ;
        à gauche d'un domaine établi (classroom.google.com), ce n'en est pas une."""
        pirated = extract_url_features("https://paypal.com.secure-verify-account.xyz/login")
        self.assertEqual(pirated["brand_left_of_domain"], 1.0)
        legit = extract_url_features("https://classroom.google.com/c/ABC")
        self.assertEqual(legit["brand_left_of_domain"], 0.0)
        self.assertEqual(legit["subdomain_of_known_domain"], 1.0)

    def test_reputation_is_graduated(self):
        """La réputation est un rang, pas un booléen : un site peu classé n'est
        pas traité comme un domaine inconnu."""
        known = extract_url_features("https://www.google.com/")
        unknown = extract_url_features("https://domaine-totalement-inconnu-xyz.top/")
        self.assertLess(known["tranco_rank"], 1_000)
        self.assertGreaterEqual(unknown["tranco_rank"], 1_500_000)

    def test_official_brand_not_flagged_as_spoofing(self):
        """Une marque officielle (paypal.com, attijariwafabank.com) ne doit jamais être signalée en usurpation."""
        f_paypal = extract_url_features("https://www.paypal.com/signin")
        self.assertEqual(f_paypal["brand_in_subdomain_or_path"], 0.0)
        self.assertEqual(f_paypal["min_brand_levenshtein_dist"], 1.0)
        self.assertEqual(f_paypal["domain_in_top_tranco"], 1.0)

        f_awb = extract_url_features("https://www.attijariwafabank.com/fr/espace-client")
        self.assertEqual(f_awb["brand_in_subdomain_or_path"], 0.0)
        self.assertEqual(f_awb["min_brand_levenshtein_dist"], 1.0)

    def test_typosquatting_and_leet_detection(self):
        """Les domaines typosquattés (paypa1, micr0soft, c1hbank) doivent avoir une faible distance de Levenshtein."""
        f_typo = extract_url_features("https://www.paypa1-security.com/signin")
        self.assertLessEqual(f_typo["min_brand_levenshtein_dist"], 0.20)

        f_ms = extract_url_features("https://login.micr0soft-support.net/auth")
        self.assertLessEqual(f_ms["min_brand_levenshtein_dist"], 0.20)

    def test_punycode_and_ip_detection(self):
        """Détection des attaques Punycode (xn--) et des adresses IP brutes."""
        f_idn = extract_url_features("https://www.xn--pple-43d.com/login")
        self.assertEqual(f_idn["has_punycode_or_homograph"], 1.0)

        f_ip = extract_url_features("http://185.220.101.44:8443/owa/auth/logon.aspx")
        self.assertEqual(f_ip["has_ip_address"], 1.0)
        self.assertEqual(f_ip["has_non_standard_port"], 1.0)
        self.assertEqual(f_ip["is_https"], 0.0)

    def test_xai_explainer_legitimate_vs_phishing(self):
        """Vérifie la cohérence des scores de risque et l'additivité exacte de TreeSHAP."""
        legit_res = self.explainer.analyze_url("https://www.paypal.com/signin")
        self.assertLess(legit_res["risk_score_pct"], 15.0)
        self.assertEqual(legit_res["verdict"], "LÉGITIME")

        phish_res = self.explainer.analyze_url("https://paypal.com.secure-verify-account.xyz/login/index.php")
        self.assertGreater(phish_res["risk_score_pct"], 85.0)
        self.assertEqual(phish_res["verdict"], "PHISHING CRITIQUE")
        self.assertTrue(len(phish_res["contextual_warnings"]) >= 1)  # Avertissement cadenas HTTPS

        # Vérification de la propriété d'additivité locale de TreeSHAP :
        # base_value + sum(shap_values) == final_log_odds -> sigmoid(final_log_odds) == risk_prob
        base_val = phish_res["shap_explanation"]["base_value_log_odds"]
        sum_shap = sum(c["shap_log_odds"] for c in phish_res["shap_explanation"]["all_features"])
        reconstructed_prob = 1.0 / (1.0 + np.exp(-(base_val + sum_shap)))
        self.assertAlmostEqual(reconstructed_prob * 100.0, phish_res["risk_score_pct"], places=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)


# --------------------------------------------------------------- validation
def test_normalize_url_accepte_et_repare():
    from app.server import normalize_url

    url, err = normalize_url("paypal.com/signin")
    assert err is None and url == "https://paypal.com/signin"

    url, err = normalize_url("  https://www.paypal.com/signin  ")
    assert err is None and url == "https://www.paypal.com/signin"


@pytest.mark.parametrize("saisie", ["", "   ", "pas une adresse", "ftp://x.com", "https://"])
def test_normalize_url_refuse_ce_qui_n_est_pas_une_adresse(saisie):
    from app.server import normalize_url

    url, err = normalize_url(saisie)
    assert url is None and err


class GardeFousTest(unittest.TestCase):
    """Deux règles imposées hors modèle : usurpation de marque et page hébergée."""

    def test_usurpation_par_sous_domaine(self):
        from src.serving import deception_of_known_brand

        self.assertTrue(deception_of_known_brand("https://paypal.com.secure-verify-account.xyz/login"))
        self.assertTrue(deception_of_known_brand("https://login.microsoft.com@portal-session.top/auth"))
        self.assertTrue(deception_of_known_brand("https://boulangerie-portal.fr/login/paypal"))

    def test_marque_legitime_non_signalee(self):
        from src.serving import deception_of_known_brand

        for url in ("https://www.paypal.com/signin?lang=fr",
                    "https://www.credit-agricole.fr/connexion",
                    "https://www.impots.gouv.fr/accueil",
                    "https://google.co.nz/",
                    "https://www.lemonde.fr/"):
            self.assertFalse(deception_of_known_brand(url), url)

    def test_plateformes_grand_public(self):
        from src.serving import hosted_on_platform

        self.assertTrue(hosted_on_platform("https://docs.google.com/presentation/d/x/pub"))
        self.assertTrue(hosted_on_platform("https://qrco.de/abc"))
        self.assertFalse(hosted_on_platform("https://docs.google.com.evil.net/x"))
        self.assertFalse(hosted_on_platform("https://www.impots.gouv.fr/accueil"))
        # le domaine nu d'une marque n'est pas une page publiée par un tiers
        self.assertFalse(hosted_on_platform("https://www.google.com/"))
        self.assertFalse(hosted_on_platform("https://www.linkedin.com/"))
        self.assertTrue(hosted_on_platform("https://mon-site.blogspot.com/article"))
        self.assertTrue(hosted_on_platform("https://www.dropbox.com/s/abc/rapport.pdf"))

    def test_page_google_docs_n_est_plus_dite_legitime(self):
        from src.xai_explainer import PhishGuardExplainer

        a = explainer().analyze_url(
            url="https://docs.google.com/presentation/d/e/2PACX/pub", dynamic_context=None, top_k_shap=3)
        self.assertNotEqual(a["verdict"], "LÉGITIME")
        self.assertTrue(any("plateforme" in w for w in a["contextual_warnings"]))


EXPLAINER = None


def explainer():
    """Un seul moteur (modèles + classement) pour toute la session de tests :
    sept chargements de joblib saturaient la mémoire de la machine et le test
    suivant restait bloqué dans la lecture du fichier."""
    global EXPLAINER
    if EXPLAINER is None:
        from src.xai_explainer import PhishGuardExplainer

        EXPLAINER = PhishGuardExplainer(models_dir="models")
    return EXPLAINER


class ExplicationsTest(unittest.TestCase):
    """Les phrases affichées ne doivent jamais contredire le verdict."""

    @classmethod
    def setUpClass(cls):
        cls.e = explainer()

    def _analyse(self, url):
        return self.e.analyze_url(url=url, dynamic_context=None, top_k_shap=6)

    def test_php_n_est_pas_un_executable(self):
        """Une page .php banale ne doit pas être décrite comme un exécutable."""
        r = self._analyse("https://www.cihbank.ma/mon-espace/login.php?session=1234")
        phrase = next(c["narrative_fr"] for c in r["shap_explanation"]["top_contributions"]
                      if c["feature"] == "has_suspicious_file_ext")
        self.assertIn("banale", phrase)
        self.assertNotIn("exécuter du code", phrase)

    def test_pas_de_vigilance_sur_un_verdict_legitime(self):
        """« point de vigilance » sous un verdict LÉGITIME est une contradiction."""
        r = self._analyse("https://www.impots.gouv.fr/accueil")
        self.assertEqual(r["verdict"], "LÉGITIME")
        for c in r["shap_explanation"]["all_features"]:
            if c["shap_log_odds"] > 0:
                self.assertNotIn("vigilance", c["narrative_fr"], c["feature"])

    def test_trois_raisons_de_familles_differentes(self):
        """Trois indices qui disent « le domaine est connu » ne font pas trois raisons."""
        r = self._analyse("https://www.impots.gouv.fr/accueil")
        cont = r["shap_explanation"]["contradiction"]
        familles = set()
        for cote in ("pousse", "retient"):
            for x in cont[cote]:
                familles.add(x["feature"])
        self.assertGreaterEqual(len(familles), 3)

    def test_zone_grise_explique_la_contradiction(self):
        r = self._analyse("https://www.cihbank.ma/mon-espace/login.php?session=1234")
        cont = r["shap_explanation"]["contradiction"]
        self.assertTrue(cont["pousse"], "une zone grise doit dire ce qui pousse")
        self.assertTrue(cont["retient"], "une zone grise doit dire ce qui retient")

    def test_benchmarks_viennent_des_mesures(self):
        """Aucun chiffre de littérature : tout doit sortir des fichiers de mesure."""
        r = self._analyse("https://www.impots.gouv.fr/accueil")
        b = r["benchmarks"]
        self.assertAlmostEqual(b["f1_test_aveugle"], 0.994, places=3)
        self.assertEqual(b["rappel_externe_phishtank_pct"], 50.6)
        self.assertNotIn("detection_rate_pct", b)  # l'ancien chiffre inventé
        self.assertNotIn("explainability_0_100", b)


class NiveauxTest(unittest.TestCase):
    """« Probable » et « zone grise » ne doivent jamais être confondus."""

    @classmethod
    def setUpClass(cls):
        cls.e = explainer()

    def test_deux_requetes_voisines_deux_scores(self):
        """Même site, deux URL voisines : le score bouge, le niveau reste cohérent.

        Les valeurs exactes sont celles que produit le modèle livré (58,5 et
        46,8), mesurées par l'API. Le cas historique « 60 contre 46,8 » datait
        d'une version antérieure du modèle : un test ne doit pas figer un chiffre
        que le code ne produit plus.
        """
        a = self.e.analyze_url(url="https://cihbank.ma/mon-espace/login.php", dynamic_context=None, top_k_shap=3)
        b = self.e.analyze_url(url="https://www.cihbank.ma/mon-espace/login.php?session=1234",
                               dynamic_context=None, top_k_shap=3)
        self.assertAlmostEqual(a["risk_score_pct"], 58.5, places=1)
        self.assertAlmostEqual(b["risk_score_pct"], 46.8, places=1)
        self.assertEqual(a["verdict_level"], "medium")
        self.assertEqual(b["verdict_level"], "medium")
        self.assertNotEqual(a["risk_score_pct"], b["risk_score_pct"])

    def test_accueil_google_n_est_pas_en_zone_grise(self):
        """Le domaine nu d'une plateforme n'est pas une page publiée par un tiers."""
        d = self.e.analyze_url(url="https://www.google.com/", dynamic_context=None, top_k_shap=3)
        self.assertEqual(d["verdict_level"], "safe")

    def test_quatre_niveaux_atteignables(self):
        """Un cas propre par niveau : les quatre verdicts doivent exister."""
        cas = {"critical": "https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201",
               "high": "https://www.annuaire-artisans.ma/fiche/12345",
               "medium": "https://www.cihbank.ma/mon-espace/login.php?session=1234",
               "safe": "https://www.impots.gouv.fr/accueil"}
        vus = {}
        for attendu, url in cas.items():
            d = self.e.analyze_url(url=url, dynamic_context=None, top_k_shap=3)
            vus[attendu] = d["verdict_level"]
        self.assertEqual(vus, {k: k for k in cas})

    def test_conclusion_suit_le_verdict(self):
        """La phrase de conclusion était figée sur la zone grise."""
        for url, ton in [("https://www.annuaire-artisans.ma/fiche/12345", "pousse"),
                         ("https://www.cihbank.ma/mon-espace/login.php?session=1234", "duel"),
                         ("https://www.impots.gouv.fr/accueil", "retient")]:
            d = self.e.analyze_url(url=url, dynamic_context=None, top_k_shap=6)
            c = d["shap_explanation"]["contradiction"]
            self.assertEqual(c["ton"], ton, url)
            if ton != "duel":
                self.assertNotIn("zone grise", c["conclusion"], url)


class RaisonsAfficheesTest(unittest.TestCase):
    """Les deux listes affichées ne doivent jamais contredire leur propre titre."""

    @classmethod
    def setUpClass(cls):
        cls.e = explainer()

    def _raisons(self, url):
        d = self.e.analyze_url(url=url, dynamic_context=None, top_k_shap=6)
        return d, d["shap_explanation"]["risk_factors_phishing"], d["shap_explanation"]["mitigating_factors_legit"]

    def test_pas_de_phrase_rassurante_dans_l_alerte(self):
        """« chemin de 0 caractère, ce qui reste court » n'est pas une alerte."""
        interdits = ("reste court", "longueur courante", "sous le seuil",
                     "aucune ressemblance", "comme d'ordinaire")
        for url in ("https://www.medi1.com", "https://www.2m.ma/",
                    "https://www.OCPgroup.ma/", "https://cihbank.ma/"):
            d, alerte, retient = self._raisons(url)
            for c in alerte[:3]:
                texte = c["narrative_fr"].lower()
                for mot in interdits:
                    self.assertNotIn(mot, texte, f"{url} : « {c['narrative_fr']} »")

    def test_verdict_par_garde_fou_donne_les_bonnes_raisons(self):
        """Un domaine officiel n'est pas une usurpation, et l'alerte dit pourquoi."""
        d, alerte, _ = self._raisons("https://cihbank.ma/")
        self.assertEqual(d["verdict_level"], "safe")
        # une page hébergée sur une plateforme grand public : verdict retenu
        d2, alerte2, _ = self._raisons("https://drive.google.com/file/d/1a2b3c/view")
        self.assertEqual(d2["verdict_level"], "medium")
        self.assertEqual(alerte2[0]["feature"], "hosted_platform")
        self.assertIn("plateforme grand public", alerte2[0]["narrative_fr"])

    def test_aucune_mesure_rassurante_servant_de_raison(self):
        """Sur cihbank.ma, le score moyen venait sans qu'aucun indice ne dise « risque ».

        Les listes ne doivent alors pas se remplir avec « chemin court » ou
        « nom d'hôte court » : c'est exactement ce que le repli produisait.
        """
        d, alerte, _ = self._raisons("https://cihbank.ma")
        # aucune raison ne doit être une mesure rassurante…
        for c in alerte[:3]:
            self.assertNotEqual(c.get("evidence_side"), "benin", c["narrative_fr"])
        # …et s'il n'y a rien du côté risque, l'interface reçoit une liste vide
        # (elle nomme alors la cause : la réputation, pas l'écriture).
        du_cote_risque = [c for c in alerte if c.get("evidence_side") == "risque"]
        self.assertEqual(du_cote_risque, [], alerte)

    def test_aucun_identifiant_technique_dans_les_phrases(self):
        """Aucun hostname_length, url_length, shap ni XGBoost à l'écran."""
        for url in ("https://www.lemonde.fr/", "https://paypal.com.secure-verify-account.xyz/login"):
            d, alerte, retient = self._raisons(url)
            textes = [c["narrative_fr"] for c in alerte + retient]
            textes += [c["narrative_fr"] for c in d["shap_explanation"]["all_features"][:20]]
            for t in textes:
                for mot in ("hostname_length", "url_length", "shap", "XGBoost", "log-odds", "feature"):
                    self.assertNotIn(mot.lower(), t.lower(), t)
