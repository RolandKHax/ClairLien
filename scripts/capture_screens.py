"""Régénère les captures d'écran du rapport et de la présentation.

Prérequis : le serveur doit tourner sur http://127.0.0.1:8000 et Playwright doit
être installé (pip install -r requirements-dev.txt && python3 -m playwright install
chromium). Sur certaines machines, Chromium réclame en plus des bibliothèques
système, passées par LD_LIBRARY_PATH.

    python3 scripts/capture_screens.py

Figures produites
  rapport       docs/rapport/figures/ui_accueil.png, ui_carte_verdict.png,
                ui_modeles.png, ui_partage.png, ui_lot.png, ui_mobile_crop.png
  présentation  docs/presentation/figures/s_accueil.png, s_verdict.png,
                s_modeles.png, s_lot.png

Les sélecteurs correspondent à l'interface livrée (app/static/index.html) :
  accueil  #view-verify, .engage ;  verdict  #result .verdict ;
  modèles  la carte dont le titre est « Avis des modèles » ;  lot  #batchResult .card
"""
from __future__ import annotations

import asyncio

from PIL import Image
from playwright.async_api import async_playwright

# Les diapositives n'ont pas besoin de captations pleine page : on garde le
# nombre de lignes visible et on recadre, plutôt que de laisser LaTeX réduire
# une image trop haute jusqu'à la rendre illisible.
LIGNES_LOT = 4

BASE = "http://127.0.0.1:8000/"
PIEGE = "https://paypal.com.secure-verify-account.xyz/login/index.php?session=849201"
R = "docs/rapport/figures/"
S = "docs/presentation/figures/"


async def main() -> None:
    async with async_playwright() as p:
        nav = await p.chromium.launch()
        erreurs: list[str] = []

        pg = await nav.new_page(viewport={"width": 1400, "height": 950}, device_scale_factor=2)
        pg.on("pageerror", lambda e: erreurs.append(str(e)[:150]))
        await pg.goto(BASE, wait_until="networkidle")
        await pg.wait_for_timeout(700)

        # accueil complet, puis cadrage serré pour la présentation
        await pg.screenshot(path=R + "ui_accueil.png", full_page=True)
        cadre = await pg.evaluate(
            """() => {const h=document.querySelector('h1').getBoundingClientRect();
                 const e=document.querySelector('.engage').getBoundingClientRect();
                 return {x:Math.max(0,h.x-45), y:Math.max(0,h.y-40), width:1120,
                         height:(e.bottom-h.top)+80};}"""
        )
        await pg.screenshot(path=S + "s_accueil.png", clip=cadre)

        # analyse d'un lien piégé, en lecture analyste
        await pg.click('.seg button[data-mode="analyst"]')
        await pg.wait_for_timeout(250)
        await pg.fill("#urlInput", PIEGE)
        await pg.click("#analyzeBtn")
        await pg.wait_for_selector("#result .verdict", timeout=60000)
        await pg.wait_for_timeout(1200)
        await (await pg.query_selector("#result .verdict")).screenshot(path=R + "ui_carte_verdict.png")
        await (await pg.query_selector("#result .verdict")).screenshot(path=S + "s_verdict.png")

        for carte in await pg.query_selector_all("#result .reveal > .card"):
            if "Avis des modèles" in (await carte.inner_text()):
                await carte.screenshot(path=R + "ui_modeles.png")
                await carte.screenshot(path=S + "s_modeles.png")
                break

        # carte à transmettre
        await pg.click("#shareAct")
        await pg.wait_for_timeout(700)
        await (await pg.query_selector("#capture")).screenshot(path=R + "ui_partage.png")
        await pg.click("#captureClose")

        # lot de douze liens, recadré aux six premières lignes
        await pg.click('.tabs button[data-view="batch"]')
        urls = "\n".join(open("docs/tests/cas_de_test.txt", encoding="utf-8").read().split())
        await pg.fill("#batchInput", urls)
        await pg.click("#batchBtn")
        await pg.wait_for_selector("#batchResult table", timeout=90000)
        await pg.wait_for_timeout(800)
        # cadre calculé en coordonnées de page (évite l'en-tête collant)
        boite = await pg.evaluate(
            """() => {const c=document.querySelector('#batchResult .card').getBoundingClientRect();
                 const tr=document.querySelectorAll('#batchResult tbody tr');
                 const y=window.scrollY, x=window.scrollX;
                 const dernier=tr[3] ? tr[3].getBoundingClientRect().bottom : c.bottom;
                 return {x:c.x+x, y:c.y+y, width:c.width,
                         height:Math.min(dernier-c.y+10, 1150)};}"""
        )
        await pg.screenshot(path=R + "ui_lot.png", full_page=True, clip=boite)
        # la présentation montre la même table, un peu plus large, cadre imposé
        await pg.screenshot(
            path=S + "s_lot.png",
            full_page=True,
            clip={"x": boite["x"] - 20, "y": boite["y"] - 8,
                  "width": boite["width"] + 40, "height": 430},
        )
        # recadrage de sûreté : jamais plus haut que 1,75 fois la largeur
        img = Image.open(R + "ui_lot.png")
        if img.size[1] / img.size[0] > 1.75:
            img.crop((0, 0, img.size[0], round(img.size[0] * 1.75))).save(R + "ui_lot.png")
        await nav.close()

        # écran étroit, lecture utilisateur
        nav2 = await p.chromium.launch()
        m = await nav2.new_page(viewport={"width": 400, "height": 860}, device_scale_factor=2)
        await m.goto(BASE, wait_until="networkidle")
        await m.fill("#urlInput", PIEGE)
        await m.click("#analyzeBtn")
        await m.wait_for_selector("#result .verdict", timeout=60000)
        await m.wait_for_timeout(800)
        await m.screenshot(path=R + "ui_mobile_crop.png", clip={"x": 0, "y": 0, "width": 400, "height": 860})
        await nav2.close()

        print("captures ok | erreurs :", erreurs)


if __name__ == "__main__":
    asyncio.run(main())
