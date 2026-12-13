# Sécurité et données personnelles

## Ce que l'outil fait des adresses analysées

- Il lit l'adresse, jamais la page : **aucune requête HTTP vers le site inspecté**.
- Il n'écrit rien sur disque pendant une analyse : ni l'adresse, ni le verdict.
- Il ne pose aucun cookie et n'utilise pas `localStorage` : rien ne subsiste d'une
  visite à l'autre.
- La seule requête sortante est une **résolution DNS du nom de domaine enregistré**
  (jamais l'adresse complète, jamais le chemin), mise en cache 24 h dans
  `data/geoip_cache.json`. Elle se coupe par `CLAIRLIEN_NETWORK_LOOKUP=0`.

## Signaler une vulnérabilité

Ouvrez un avis privé (« Security advisory ») sur le dépôt plutôt qu'une issue
publique. Décrivez la reproduction, l'effet observé et la version concernée. Le
projet est un travail étudiant : il n'y a pas d'engagement de délai, mais toute
remontée sérieuse sera traitée et créditée, sauf demande contraire.

## Limites assumées

Cet outil **n'est pas un antivirus** et ne remplace pas une passerelle de
sécurité. Il annonce un lien piégé sur deux environ sur des campagnes réelles
extérieures (voir la section 5.8 du rapport) : un verdict « sans danger apparent »
n'autorise jamais à saisir un identifiant sans vérifier l'expéditeur.
