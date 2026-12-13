"""Contrôle typographique des PDF livrés.

Attrape les défauts invisibles à l'œil pressé : caractères qui ne sont pas dans
la police et que LaTeX remplace silencieusement, références non résolues (`??`),
guillemets français cassés (`ń` et `ż` sont ce que devient « … » quand la
police EC n'a pas le glyphe).

    python3 outils/verifier_pdf.py

Code de sortie 0 si tout est propre, 1 sinon — utilisable en intégration continue.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pymupdf

RACINE = Path(__file__).resolve().parents[1]
PDF = [
    "docs/rapport/RAPPORT_ClairLien.pdf",
    "docs/presentation/PRESENTATION_ClairLien.pdf",
    "docs/presentation/PRESENTATION_ClairLien_courte.pdf",
]

# glyphes légitimes au-delà de l'ASCII
PERMIS = set(
    "àâäéèêëîïôöùûüçœæÀÂÄÉÈÊËÎÏÔÖÙÛÜÇŒÆ"
    "°²³¹«»‘’“”…€§µ·×÷±≤≥→←↔–—"
    "•▪■□●○◆✓✗"
    "\u00a0\u202f\u2009\u200b"
)
# ligatures typographiques produites par microtype, sans danger
LIGATURES = set("ﬁﬂﬀﬃﬄ")


def main() -> int:
    souci = 0
    for nom in PDF:
        f = RACINE / nom
        if not f.exists():
            print(f"ABSENT  {nom}")
            souci += 1
            continue
        doc = pymupdf.open(f)
        texte = "".join(p.get_text() for p in doc)
        etranges = {c for c in texte if ord(c) > 127 and c not in PERMIS and c not in LIGATURES}
        refs = texte.count("??")
        etat = "OK"
        details = []
        if etranges:
            etat = "DÉFAUT"
            for c in sorted(etranges):
                pages = [i + 1 for i, p in enumerate(doc) if c in p.get_text()]
                details.append(f"caractère {c!r} (U+{ord(c):04X}) pages {pages[:6]}")
        if refs:
            etat = "DÉFAUT"
            details.append(f"{refs} référence(s) non résolue(s) « ?? »")
        if etat != "OK":
            souci += 1
        print(f"{etat:7s} {nom} — {doc.page_count} pages")
        for d in details:
            print("        " + d)
    return 0 if souci == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
