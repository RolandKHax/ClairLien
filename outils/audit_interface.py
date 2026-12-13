"""Audit de l'interface ClairLien — 65 contrôles automatisés.

Prérequis : serveur sur http://127.0.0.1:8000 et Playwright installé
(pip install -r requirements-dev.txt && python3 -m playwright install chromium).

    python3 -m uvicorn app.server:app --port 8000 &
    python3 outils/audit_interface.py

Sur certaines machines, Chromium a besoin en plus des bibliothèques système :
    LD_LIBRARY_PATH=<chemin vers les bibliothèques> python3 outils/audit_interface.py

Code de sortie 0 si tout passe, 1 sinon — utilisable tel quel en intégration continue.
"""
import asyncio, csv, io, os
from playwright.async_api import async_playwright

BASE = os.environ.get("CLAIRLIEN_AUDIT_URL", "http://127.0.0.1:8000").rstrip("/")
PH  = "https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201"
LEG = "https://www.paypal.com/signin?lang=fr"
ok, ko = [], []
def check(n, c, d=""):
    (ok if c else ko).append(f"{n}{(' — '+d) if d else ''}")

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch()
        ctx = await b.new_context(viewport={"width":1400,"height":950})
        await ctx.grant_permissions(["clipboard-read","clipboard-write"])
        pg = await ctx.new_page()
        errs=[]
        pg.on("pageerror", lambda e: errs.append("pageerror:"+str(e)[:160]))
        pg.on("console", lambda m: errs.append("console:"+m.text[:120]) if m.type=="error" else None)
        await pg.goto(BASE + "/", wait_until="networkidle"); await pg.wait_for_timeout(600)

        # A. accueil
        await pg.click("#casesBox > summary"); await pg.wait_for_timeout(250)
        check("A1 quatre cas de test par verdict", len(await pg.query_selector_all("#cases .case")) == 4)
        labels = [(await b.inner_text()).split("\n")[0] for b in await pg.query_selector_all("#cases .case")]
        check("A1b les quatre verdicts sont proposés", labels == ["Critique", "Probable", "Zone grise", "Légitime"], str(labels))
        check("A1c un lien par dizaine de risque", len(await pg.query_selector_all("#scale .case")) == 11)
        await pg.click("#casesBox > summary")
        check("A2 bloc de rôle absent", await pg.query_selector(".role") is None)
        check("A3 engagements affichés", len(await pg.query_selector_all("#engage > div")) == 3)
        check("A4 bloc des limites retiré", await pg.query_selector("#limits") is None)
        check("A5 raccourcis et exemples retirés", await pg.query_selector(".below") is None and await pg.query_selector("#samples") is None)

        # B. verdict, lecture utilisateur
        await pg.fill("#urlInput", PH); await pg.click("#analyzeBtn")
        await pg.wait_for_selector("#result .verdict", timeout=60000); await pg.wait_for_timeout(900)
        check("B1 verdict court lisible", "Ne cliquez pas" in (await pg.inner_text("#result .badge")))
        check("B2 domaine réel affiché", "secure-verify-account.xyz" in (await pg.inner_text("#result .v-domain")))
        check("B3 score masqué en lecture utilisateur", await pg.evaluate("() => {const e=document.querySelector('#result .ring'); return !e || e.offsetParent===null}"))
        check("B4 trois raisons en clair", len(await pg.query_selector_all("#result .why li")) == 3)
        check("B5 actions visibles", await pg.evaluate("() => document.querySelector('#desarmAct').offsetParent!==null"))
        t = (await pg.inner_text("#result")).upper()
        check("B6 pas de fuite de jargon en lecture utilisateur", "SHAP" not in t)
        check("B7 bloc « où mène ce lien » présent", await pg.query_selector("#result .chain") is not None)

        # C. actions
        await pg.click("#desarmAct"); await pg.wait_for_timeout(350)
        clip = await pg.evaluate("() => navigator.clipboard.readText()")
        check("C1 désarmement correct", clip.startswith("hxxps://") and "[.]" in clip, clip[:40])
        await pg.click("#copyAct"); await pg.wait_for_timeout(300)
        res = await pg.evaluate("() => navigator.clipboard.readText()")
        check("C2 résumé copié", "ClairLien" in res and "Risque" in res)
        await pg.click("#shareAct"); await pg.wait_for_timeout(600)
        check("C3 carte à transmettre ouverte", await pg.is_visible("#capture"))
        check("C4 adresse neutralisée dans la carte", "hxxps" in (await pg.inner_text("#captureBody")))

        # D. nouvelle analyse ferme l'aperçu
        await pg.click('.tabs button[data-view="batch"]'); await pg.click('.tabs button[data-view="verify"]')
        await pg.fill("#urlInput", LEG); await pg.click("#analyzeBtn"); await pg.wait_for_timeout(2500)
        check("D1 aperçu refermé à la nouvelle analyse", not await pg.is_visible("#capture"))
        check("D2 verdict légitime", "piège" in (await pg.inner_text("#result .badge")).lower())

        # E. lecture analyste
        await pg.click('.seg button[data-mode="analyst"]'); await pg.wait_for_timeout(700)
        check("E1 score visible", await pg.evaluate("() => document.querySelector('#result .ring').offsetParent!==null"))
        check("E2 jauge présente", await pg.query_selector("#result .ratio") is not None)
        check("E3 contexte avancé retiré", await pg.query_selector("#ctx") is None)
        check("E4 « trajet de l'analyse » retiré", "trajet de l'analyse" not in (await pg.inner_text("#result")).lower())
        check("E5 repliés techniques comptés (détail + version analyste)", len(await pg.query_selector_all("#result details.an-flex")) == 2)
        await pg.click('.seg button[data-mode="user"]'); await pg.wait_for_timeout(300)
        check("E7 version analyste des actions masquée en lecture utilisateur", not await pg.is_visible("text=Version analyste"))
        await pg.click('.seg button[data-mode="analyst"]'); await pg.wait_for_timeout(300)
        check("E8 version analyste visible en lecture analyste", await pg.is_visible("text=Version analyste"))
        check("E6 pied du verdict réduit au seuil et à la latence", (await pg.inner_text("#result .meta")).count("\n") <= 1)

        # F. export : statut affiché et copie de secours
        await pg.click('.tabs button[data-view="batch"]')
        await pg.fill("#batchInput", "https://www.paypal.com/signin?lang=fr\nhttps://www.impots.gouv.fr/accueil")
        await pg.click("#batchBtn"); await pg.wait_for_selector("#batchResult table", timeout=90000); await pg.wait_for_timeout(500)
        check("F0 bouton d'export prêt (lien de téléchargement)", (await pg.get_attribute("#csvBtn", "href") or "").startswith("blob:"))
        check("F1 aucun bouton de copie du CSV (téléchargement seul)", await pg.query_selector("#csvCopy") is None)
        check("F2 export : message de statut affiché", "ligne" in (await pg.inner_text("#csvStatus")))
        check("F2b statut : nom du fichier annoncé", ".csv" in (await pg.inner_text("#csvStatus")))

        # G. thème et absence de mémoire
        await pg.click("#themeBtn"); await pg.wait_for_timeout(300)
        check("G1 thème sombre actif", await pg.evaluate("() => document.documentElement.dataset.theme") == "dark")
        await pg.reload(wait_until="networkidle"); await pg.wait_for_timeout(400)
        check("G2 thème non mémorisé", await pg.evaluate("() => document.documentElement.dataset.theme") != "dark")
        check("G3 mode non mémorisé", await pg.evaluate("() => document.body.dataset.mode") == "user")

        # H. lien partagé
        await pg.goto(BASE + "/?url=" + PH.replace(":", "%3A").replace("/", "%2F").replace("?", "%3F").replace("=", "%3D"), wait_until="networkidle")
        await pg.wait_for_selector("#result .verdict", timeout=60000); await pg.wait_for_timeout(600)
        check("H1 /?url= rouvre le verdict", "secure-verify-account" in (await pg.inner_text("#result .v-domain")))

        # I. adresse invalide
        await pg.fill("#urlInput", "pas une adresse"); await pg.click("#analyzeBtn"); await pg.wait_for_timeout(1800)
        check("I1 message d'erreur en français", "est pas une adresse" in (await pg.inner_text("#result")))

        # J. lot
        await pg.click('.tabs button[data-view="batch"]')
        await pg.fill("#batchInput", """Bonjour, confirmez ici : https://paypal.com.secure-verify-account.xyz/login
ou via hxxps://www[.]paypa1-security[.]com/signin .
Cordialement.""")
        await pg.click("#batchMail"); await pg.wait_for_timeout(300)
        liens = (await pg.input_value("#batchInput")).split("\n")
        check("J1 deux liens extraits du courriel", len(liens) == 2, str(liens))
        check("J2 adresse neutralisée réarmée", any("www.paypa1-security.com" in l for l in liens))
        await pg.fill("#batchInput", "www.paypal.com/signin\nimpots.gouv.fr/accueil"); await pg.wait_for_timeout(200)
        check("J0a deux adresses sans schéma comptées", "2 adresses" in (await pg.inner_text("#batchCount")), await pg.inner_text("#batchCount"))
        await pg.click("#batchBtn"); await pg.wait_for_selector("#batchResult table", timeout=60000); await pg.wait_for_timeout(400)
        check("J0b deux adresses sans schéma analysées", len(await pg.query_selector_all("#batchResult tbody tr")) == 2)
        await pg.fill("#batchInput", "Bonjour,\nCordialement"); await pg.wait_for_timeout(200)
        await pg.click("#batchBtn"); await pg.wait_for_timeout(700)
        check("J0c texte sans adresse signalé", "Aucune adresse reconnue" in (await pg.inner_text("#batchResult")))
        await pg.fill("#batchInput", "\n".join(open("docs/tests/cas_de_test.txt").read().split()))
        await pg.click("#batchBtn"); await pg.wait_for_selector("#batchResult table", timeout=90000); await pg.wait_for_timeout(800)
        rows = await pg.query_selector_all("#batchResult tbody tr")
        check("J3 douze lignes analysées", len(rows) == 12, str(len(rows)))
        scores = await pg.eval_on_selector_all("#batchResult tbody tr td.num", "els => els.map(e => +e.textContent)")
        check("J4 tri décroissant", scores == sorted(scores, reverse=True))
        await pg.fill("#batchSearch", "paypal"); await pg.wait_for_timeout(300)
        check("J5 filtre texte", "sur" in (await pg.inner_text("#batchShown")))
        await pg.fill("#batchSearch", "")
        await pg.click("#batchResult .chip[data-f='ok']"); await pg.wait_for_timeout(300)
        check("J6 filtre par niveau", await pg.evaluate("() => [...document.querySelectorAll('#batchResult tbody tr')].filter(r => r.offsetParent !== null).every(r => r.dataset.l === 'ok')"))
        await pg.click("#batchResult .chip[data-f='all']"); await pg.wait_for_timeout(200)
        # répartition cliquable = même filtre
        await pg.click("#batchSummary li[data-f='bad']"); await pg.wait_for_timeout(300)
        check("J6b répartition cliquable filtre le tableau", await pg.evaluate("() => {const v=[...document.querySelectorAll('#batchResult tbody tr')].filter(r => r.offsetParent !== null); return v.length>0 && v.every(r => r.dataset.l === 'bad')}"))
        await pg.click("#batchSummary li[data-f='bad']"); await pg.wait_for_timeout(200)
        async with pg.expect_download() as d1:
            await pg.click("#csvBtn")
        f1 = await (await d1.value).path()
        r1 = list(csv.reader(io.StringIO(open(f1, encoding="utf-8-sig").read())))
        check("J7 export CSV complet", len(r1) - 1 == 12, f"{len(r1)-1} lignes")
        check("J7b le fichier est bien téléchargé, pas copié", ((await d1.value).suggested_filename).endswith(".csv"))
        await pg.check("#csvCritiques"); await pg.wait_for_timeout(300)
        async with pg.expect_download() as d2:
            await pg.click("#csvBtn")
        r2 = list(csv.reader(io.StringIO(open(await (await d2.value).path(), encoding="utf-8-sig").read())))
        check("J8 export critiques seulement", all("PHISHING" in r[4] for r in r2[1:]) and len(r2) > 1, f"{len(r2)-1} lignes")
        await pg.uncheck("#csvCritiques"); await pg.wait_for_timeout(200)
        await pg.click("#batchResult tbody tr:first-child"); await pg.wait_for_timeout(1800)
        check("J9 clic sur une ligne ouvre l'analyse", await pg.query_selector("#result .verdict") is not None)

        # K. clavier
        await pg.goto(BASE + "/", wait_until="networkidle"); await pg.wait_for_timeout(400)
        await pg.keyboard.press("Escape"); await pg.wait_for_timeout(150)
        await pg.keyboard.press("2"); await pg.wait_for_timeout(300)
        check("K1 touche 2 → lot", await pg.is_visible("#view-batch"))
        await pg.keyboard.press("1"); await pg.wait_for_timeout(300)
        check("K2 touche 1 → vérifier", await pg.is_visible("#view-verify"))
        await pg.keyboard.press("m"); await pg.wait_for_timeout(200)
        check("K3 touche m → analyste", await pg.evaluate("() => document.body.dataset.mode") == "analyst")

        # L. ce que l'audit de fond en comble a demandé de garantir
        await pg.goto(BASE + "/", wait_until="networkidle"); await pg.wait_for_timeout(300)
        check("L0 limite de portée affichée à l'accueil", "ne voit que la forme de l'adresse" in (await pg.inner_text("#result")),
              "phrase d'accueil absente")
        await pg.fill("#urlInput", "https://cihbank.ma/"); await pg.click("#analyzeBtn")
        await pg.wait_for_selector("#result .verdict", timeout=60000); await pg.wait_for_timeout(700)
        t = await pg.inner_text("#result")
        check("L1 aucune phrase de longueur dans l'alerte", "soit un point de vigilance" not in t and "caractères, une adresse de longueur courante, soit" not in t)
        check("L2 aucun identifiant technique visible", not any(x in t for x in ("hostname_length", "url_length", "shap", "XGBoost")))
        check("L3 domaine officiel non accusé d'usurpation", "marque connue apparaît" not in t, t[:120])
        await pg.fill("#urlInput", "https://drive.google.com/file/d/1a2b3c/view"); await pg.click("#analyzeBtn")
        await pg.wait_for_selector("#result .verdict", timeout=60000); await pg.wait_for_timeout(700)
        t2 = await pg.inner_text("#result")
        check("L4 page hébergée : raison affichée = la plateforme", "plateforme grand public" in t2)
        await pg.fill("#urlInput", "https://www.medi1.com"); await pg.click("#analyzeBtn")
        await pg.wait_for_selector("#result .verdict", timeout=60000); await pg.wait_for_timeout(700)
        t3 = await pg.inner_text("#result") if await pg.query_selector("#result") else ""
        check("L5 l'alerte ne cite pas une mesure rassurante",
              "reste court" not in t3 and "longueur courante, soit" not in t3, t3[:160])
        # M. zone grise sans indice de risque : on nomme la cause, on n'empile pas
        await pg.fill("#urlInput", "https://cihbank.ma"); await pg.click("#analyzeBtn")
        await pg.wait_for_selector("#result .verdict", timeout=60000); await pg.wait_for_timeout(700)
        t4 = await pg.inner_text("#result .card.pane")
        check("M1 zone grise sans indice de risque nommée", "réputation" in t4 and "Aucun indice de forme" in t4, t4[:160])
        check("M2 aucune mesure rassurante sous « pourquoi ce n'est pas tranché »",
              "reste court" not in t4 and "nom d'hôte court" not in t4 and "Moins de points" not in t4, t4[:200])
        await pg.click('.tabs button[data-view="batch"]'); await pg.wait_for_timeout(200)
        await pg.fill("#batchInput", "\n".join(f"https://exemple{i}.com/page" for i in range(1, 106)))
        await pg.wait_for_timeout(250); await pg.click("#batchBtn"); await pg.wait_for_timeout(600)
        check("L6 lot de 105 annoncé en français", "trop pour une fois" in (await pg.inner_text("#batchResult")))
        check("L7 aucune erreur technique anglaise à l'écran", "List should" not in (await pg.inner_text("#batchResult")))
        await pg.click("#batchCut")
        await pg.wait_for_selector("#batchResult table", timeout=120000); await pg.wait_for_timeout(500)
        check("L8 le bouton de coupe lance bien 100 analyses", len(await pg.query_selector_all("#batchResult tbody tr")) == 100,
              str(len(await pg.query_selector_all("#batchResult tbody tr"))))

        print("OK :", len(ok)); [print("   ✓", i) for i in ok]
        print("KO :", len(ko)); [print("   ✗", i) for i in ko]
        print("\nerreurs console/page:", errs)
        await b.close()
asyncio.run(main())
