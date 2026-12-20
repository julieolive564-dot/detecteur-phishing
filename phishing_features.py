"""Extraction d'indices (features) a partir d'une adresse web (URL).

Les fonctions lisent uniquement le texte de l'adresse : elles ne visitent jamais le site.
"""
import re
from urllib.parse import urlparse


def extraire_features(url):
    if "://" not in url:
        url = "http://" + url
    p = urlparse(url)
    hote = p.netloc.lower()
    mots = ["login", "secure", "verify", "update", "account", "bank", "confirm", "password"]
    return {
        "longueur_url": len(url),
        "longueur_hote": len(hote),
        "nb_points": url.count("."),
        "nb_tirets": url.count("-"),
        "nb_arobase": url.count("@"),
        "nb_chiffres": sum(c.isdigit() for c in url),
        "a_adresse_ip": int(bool(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", hote.split(":")[0]))),
        "https": int(p.scheme == "https"),
        "nb_sous_domaines": max(hote.count(".") - 1, 0),
        "nb_mots_suspects": sum(m in url.lower() for m in mots),
    }


def extraire_features2(url):
    f = extraire_features(url)
    if "://" not in url:
        url = "http://" + url
    p = urlparse(url)
    hote = p.netloc.lower().split(":")[0]
    mots_hote = re.split(r"[.\-]", hote)
    f["longueur_chemin"] = len(p.path)
    f["nb_slash"] = url.count("/")
    f["nb_parametres"] = url.count("?") + url.count("&") + url.count("=")
    f["nb_chiffres_hote"] = sum(c.isdigit() for c in hote)
    f["nb_tirets_hote"] = hote.count("-")
    f["www_present"] = int(hote.startswith("www."))
    f["nb_mots_hote"] = len(mots_hote)
    f["plus_long_mot_hote"] = max(len(m) for m in mots_hote)
    f["ratio_chiffres"] = f["nb_chiffres"] / len(url)
    f["tld_suspect"] = int(
        hote.split(".")[-1] in ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "icu", "site", "online"]
    )
    return f
