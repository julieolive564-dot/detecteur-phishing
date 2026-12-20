"""Analyse d'une adresse web (version 2) : liste blanche + modele + risque en 3 niveaux.

L'adresse n'est jamais visitee : seul son texte est analyse.
Necessite phishing_features.py dans le meme dossier.

IMPORTANT : adresse_modele() est utilisee a la fois pour entrainer le modele et pour
analyser une adresse. Les deux doivent traiter les adresses exactement de la meme facon.
"""
import pandas as pd
from urllib.parse import urlparse
from phishing_features import extraire_features2

# Plateformes d'hebergement gratuites : n'importe qui peut y creer un faux site,
# donc on ne leur fait jamais confiance automatiquement.
EXCLUS = {
    "blogspot.com", "github.io", "weebly.com", "wixsite.com", "herokuapp.com",
    "web.app", "firebaseapp.com", "netlify.app", "pages.dev", "workers.dev",
    "vercel.app", "wordpress.com", "sites.google.com", "notion.site",
}

SEUIL_VERIFIER = 30   # en dessous : plutot sur
SEUIL_DANGER = 70     # au dessus : dangereux


def _parse(url):
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    return urlparse(url)


def adresse_modele(url):
    """Ramene une adresse au niveau du nom de domaine, sans 'www.' au debut.

    Les domaines de la liste Tranco n'ont jamais de 'www.', alors que les gens
    l'ecrivent souvent : sans cette normalisation, le modele apprend que 'www' = phishing.
    """
    netloc = _parse(url).netloc.lower()
    if netloc.startswith("www."):
        netloc = netloc[4:]
    return "https://" + netloc


def creer_liste_blanche(domaines, n=5000):
    """Garde les n domaines les plus populaires, sans les plateformes gratuites."""
    return set(list(domaines)[:n]) - EXCLUS


def est_connu(url, liste_blanche):
    """Vrai si le vrai nom d'hote est un domaine populaire ou un sous-domaine de celui-ci."""
    h = (_parse(url).hostname or "").lower()
    labels = h.split(".")
    return any(".".join(labels[i:]) in liste_blanche for i in range(len(labels) - 1))


def analyser(url, modele, liste_blanche):
    """Renvoie (niveau, risque en %). Le risque vaut None si l'adresse est invalide."""
    h = (_parse(url).hostname or "").lower()
    if "." not in h:
        return "Adresse invalide", None
    if est_connu(url, liste_blanche):
        return "Sur (site tres connu)", 0
    x = pd.DataFrame([extraire_features2(adresse_modele(url))])
    risque = round(modele.predict_proba(x)[0][1] * 100)
    if risque < SEUIL_VERIFIER:
        return "Plutot sur", risque
    if risque < SEUIL_DANGER:
        return "A verifier", risque
    return "Dangereux", risque
