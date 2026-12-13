"""Collecte d'URL légitimes réelles à partir des sitemaps et de robots.txt.

Le corpus précédent fabriquait ses liens légitimes en collant un chemin inventé
sur un nom de domaine Tranco : d'où zéro sous-domaine, zéro identifiant, zéro
majuscule — et un modèle qui apprenait « sous-domaine = piège ». Ce script
remplace cette fabrication par une collecte de vraies adresses publiées par les
sites eux-mêmes.

    python3 scripts/collect_real_legit.py --limit 1500

Écrit data/real_legit_urls.csv (checkpoint : le script reprend où il s'est
arrêté).
"""
from __future__ import annotations

import argparse
import csv
import gzip
import io
import html
import random
import re
import sys
import time
import urllib.error
import urllib.robotparser
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUT = DATA / "real_legit_urls.csv"   # remplacé par --out si fourni

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36"
LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
SITEMAP_RE = re.compile(r"(?im)^\s*sitemap:\s*(\S+)\s*$")

# On écarte les chemins qui ne disent rien de la structure d'une URL.
USELESS = re.compile(
    r"(\.(css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|pdf|zip|mp4|mp3|xml)(\?|$)"
    r"|/(wp-json|wp-content|wp-includes|feed|rss|cdn-cgi|static/build)/"
    r"|sitemap|\?yyyy=|&amp;yyyy)", re.I)

HREF_RE = re.compile(r'href=["\'](https?://[^"\'>\s]{6,300})["\']', re.I)


LANG_SEG = re.compile(r"^/(?:[a-z]{2}(?:[-_][A-Za-z]{2})?|en|fr|de|es|it|pt|nl|ru|zh|ja|ar)(?=/|$)")


def _structure_key(url: str) -> str:
    """Clé de déduplication : hôte + chemin débarrassé des segments de langue."""
    pr = urlparse(url)
    path = LANG_SEG.sub("", pr.path).rstrip("/")
    return f"{pr.netloc.lower()}{path}?{len(pr.query)}"


def _registrable(host: str) -> str:
    """Approximation du domaine enregistré (suffisante pour filtrer)."""
    parts = host.lower().split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "gov", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _get(url: str, timeout: float = 8.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read(3_000_000)
        if url.endswith(".gz") or r.headers.get("Content-Encoding") == "gzip":
            try:
                raw = gzip.decompress(raw)
            except Exception:
                pass
        charset = r.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, "ignore")


def find_sitemaps(domain: str) -> list[str]:
    """robots.txt d'abord, puis les emplacements conventionnels."""
    found: list[str] = []
    try:
        robots = _get(f"https://{domain}/robots.txt", timeout=6)
        found += [u.strip() for u in SITEMAP_RE.findall(robots)]
    except Exception:
        pass
    for guess in (f"https://{domain}/sitemap.xml", f"https://{domain}/sitemap_index.xml",
                  f"https://{domain}/wp-sitemap.xml"):
        if len(found) >= 2:
            break
        found.append(guess)
    return list(dict.fromkeys(found))


def harvest_homepage_links(domain: str, limit: int = 12) -> list[dict]:
    """Liens internes réels de la page d'accueil, sous-domaines compris."""
    out: list[str] = []
    for start in (f"https://{domain}/", f"https://www.{domain}/"):
        try:
            page = _get(start, timeout=8)
        except Exception:
            continue
        base = _registrable(urlparse(start).netloc)
        for href in HREF_RE.findall(page):
            href = html.unescape(href)
            host = urlparse(href).netloc.split(":")[0].lower()
            if not host or _registrable(host) != base:
                continue
            if USELESS.search(href) or len(href) > 300:
                continue
            out.append(href)
        if out:
            break

    out = list(dict.fromkeys(out))
    seen, dedup = set(), []
    for u in out:
        k = _structure_key(u)
        if k in seen:
            continue
        seen.add(k)
        dedup.append(u)
    out = dedup
    # on valorise les sous-domaines : ce sont eux qui manquaient au corpus d'origine
    out.sort(key=lambda u: (urlparse(u).netloc != domain and urlparse(u).netloc != f"www.{domain}",
                            len(urlparse(u).path) > 1), reverse=True)
    return [{"url": u, "domain": domain, "source": "homepage"} for u in out[:limit]]


def harvest_domain(domain: str, per_domain: int = 20) -> list[dict]:
    """Renvoie jusqu'à `per_domain` URL réelles d'un domaine."""
    urls: list[str] = []
    for sm in find_sitemaps(domain)[:2]:
        try:
            txt = _get(sm)
        except Exception:
            continue
        locs = LOC_RE.findall(txt)
        if not locs:
            continue
        # sitemap index : on descend dans les premiers sous-plans
        children = [l for l in locs if l.endswith(".xml") or l.endswith(".xml.gz")][:2]
        for child in children:
            try:
                locs += LOC_RE.findall(_get(child))
            except Exception:
                continue
        urls += locs
        if len(urls) >= per_domain * 4:
            break

    clean: list[str] = []
    for u in urls:
        if not u.startswith(("http://", "https://")) or USELESS.search(u):
            continue
        if len(u) > 300 or " " in u:
            continue
        host = urlparse(u).netloc.split(":")[0].lower()
        if not host.endswith(domain) and domain not in host:
            continue
        clean.append(u)

    clean = [html.unescape(u) for u in clean]
    clean = list(dict.fromkeys(clean))
    seen, dedup = set(), []
    for u in clean:
        k = _structure_key(u)
        if k in seen:
            continue
        seen.add(k)
        dedup.append(u)
    clean = dedup
    # on garde en priorité les URL qui portent une structure intéressante
    def richness(u: str) -> tuple:
        return (len(urlparse(u).path) > 1, u.count("/") >= 3, len(urlparse(u).query) > 0)

    clean.sort(key=richness, reverse=True)
    rows = [{"url": u, "domain": domain, "source": "sitemap"} for u in clean[:per_domain]]
    seen = {r["url"] for r in rows}
    for r in harvest_homepage_links(domain, limit=max(4, per_domain // 2)):
        if r["url"] not in seen:
            rows.append(r)
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=2500, help="nombre de domaines à visiter")
    ap.add_argument("--per-domain", type=int, default=20)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--head-size", type=int, default=5000,
                    help="taille de la tête Tranco tirée (le reste vient de la queue)")
    ap.add_argument("--out", default=None, help="fichier de sortie (défaut data/real_legit_urls.csv)")
    ap.add_argument("--top-only", action="store_true",
                    help="ne visiter que la tête Tranco (grands domaines mondiaux)")
    args = ap.parse_args()

    global OUT
    if args.out:
        OUT = DATA / args.out

    tranco = (DATA / "tranco_top100k.txt").read_text(encoding="utf-8").split()
    # par défaut : moitié dans la tête (sites très connus), moitié dans la queue
    head = tranco[:args.head_size]
    tail = tranco[5000:100_000]
    rnd = random.Random(args.seed)
    if args.top_only:
        picked = head[: args.limit]
    else:
        picked = rnd.sample(head, min(args.limit // 2, len(head))) + \
                 rnd.sample(tail, min(args.limit - args.limit // 2, len(tail)))

    done: set[str] = set()
    rows: list[dict] = []
    if OUT.exists():
        with OUT.open(encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                rows.append(r)
                done.add(r["domain"])
        print(f"reprise : {len(rows):,} URL déjà collectées sur {len(done):,} domaines")

    todo = [d for d in picked if d not in done]
    print(f"{len(todo):,} domaines à visiter")

    t0 = time.time()
    new_rows: list[dict] = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(harvest_domain, d, args.per_domain): d for d in todo}
        for i, fut in enumerate(as_completed(futures), 1):
            try:
                got = fut.result()
            except Exception:
                got = []
            new_rows += got
            if i % 100 == 0:
                el = time.time() - t0
                print(f"  {i:5d}/{len(todo):,} domaines  {len(new_rows):,} URL  "
                      f"({el:.0f}s, {i/el:.1f} dom/s)", flush=True)
                with OUT.open("w", newline="", encoding="utf-8") as fh:
                    w = csv.DictWriter(fh, fieldnames=["url", "domain", "source"])
                    w.writeheader()
                    w.writerows(rows + new_rows)

    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["url", "domain", "source"])
        w.writeheader()
        w.writerows(rows + new_rows)

    total = len(rows) + len(new_rows)
    domains_with = len({r["domain"] for r in rows + new_rows})
    print(f"\n{total:,} URL réelles sur {domains_with:,} domaines -> {OUT}")
    print(f"durée {time.time()-t0:.0f}s")


if __name__ == "__main__":
    main()
