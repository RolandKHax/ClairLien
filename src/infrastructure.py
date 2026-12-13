"""Résolution réseau minimale et respectueuse : domaine → IP → pays/ASN.

Garde-fous :
  * on ne résout que le **domaine enregistré** (jamais l'URL ni son chemin) ;
  * on ne récupère **jamais** la page, aucun HTML n'est téléchargé ;
  * délai maximal court (0,6 s par requête), résultats mis en cache (positifs et négatifs) ;
  * désactivable par variable d'environnement `CLAIRLIEN_NETWORK_LOOKUP=0` (mode hors-ligne).
"""
from __future__ import annotations

import json
import os
import socket
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

CACHE_PATH = Path(__file__).resolve().parents[1] / "data" / "geoip_cache.json"
TTL_SECONDS = 24 * 3600
DNS_TIMEOUT = 0.6
GEO_TIMEOUT = 0.6
GEO_ENDPOINT = ("http://ip-api.com/json/{ip}"
                "?fields=status,country,countryCode,city,isp,org,as,lat,lon")

_cache: Dict[str, Dict[str, Any]] = {}
_loaded = False


def enabled() -> bool:
    return os.environ.get("CLAIRLIEN_NETWORK_LOOKUP", "1") != "0"


def _load_cache() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    try:
        if CACHE_PATH.exists():
            raw = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
            now = time.time()
            _cache.update({k: v for k, v in raw.items() if now - v.get("ts", 0) < TTL_SECONDS})
    except (OSError, ValueError):
        pass


def _save_cache() -> None:
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(_cache, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


def _dns(domain: str) -> Optional[str]:
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(DNS_TIMEOUT)
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip = info[4][0]
            if ":" not in ip:                      # on garde l'IPv4, plus lisible
                return ip
        return infos[0][4][0] if infos else None
    except (socket.gaierror, OSError):
        return None
    finally:
        socket.setdefaulttimeout(previous)


def _geo(ip: str) -> Dict[str, Any]:
    try:
        req = urllib.request.Request(GEO_ENDPOINT.format(ip=ip),
                                     headers={"User-Agent": "ClairLien/3.0 (lab)"})
        with urllib.request.urlopen(req, timeout=GEO_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") != "success":
            return {}
        return {
            "country": data.get("country"),
            "country_code": data.get("countryCode"),
            "city": data.get("city"),
            "org": data.get("org") or data.get("isp"),
            "asn": (data.get("as") or "").split(" ")[0] or None,
            "lat": data.get("lat"),
            "lon": data.get("lon"),
        }
    except Exception:                                     # réseau indisponible : on n'invente rien
        return {}


def lookup(domain: str) -> Dict[str, Any]:
    """Retourne {resolved, ip, ...géo, cached}. Jamais d'exception."""
    if not domain:
        return {"resolved": False, "reason": "domaine vide"}
    _load_cache()
    key = domain.lower().strip()
    hit = _cache.get(key)
    if hit and time.time() - hit.get("ts", 0) < TTL_SECONDS:
        out = dict(hit)
        out["cached"] = True
        return out

    if not enabled():
        return {"resolved": False, "reason": "résolution désactivée (mode hors-ligne)",
                "cached": False}

    ip = _dns(key)
    if not ip:
        result = {"resolved": False, "reason": "nom de domaine non résolu (NXDOMAIN)",
                  "ts": time.time()}
    else:
        result = {"resolved": True, "ip": ip, **_geo(ip), "ts": time.time()}
    # Le cache vit en mémoire : la promesse affichée est qu'aucune adresse
    # analysée ne laisse de trace sur disque. Une variable d'environnement permet
    # de le persister pour les scripts d'évaluation, jamais pendant le service.
    _cache[key] = result
    if os.environ.get("CLAIRLIEN_PERSIST_CACHE") == "1":
        _save_cache()
    out = dict(result)
    out.pop("ts", None)
    out["cached"] = False
    return out
