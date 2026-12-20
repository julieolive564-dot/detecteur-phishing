"""Detection d'usurpation de marque + analyse finale avec explications.

Idee : un faux site contient souvent le nom d'une marque connue (orange, paypal...)
sans etre le site officiel de cette marque. Le modele seul ne sait pas faire cette
difference, donc on ajoute une regle experte par-dessus.

Necessite detecteur2.py et phishing_features.py dans le meme dossier.
"""
from detecteur2 import _parse, est_connu, analyser, SEUIL_VERIFIER, SEUIL_DANGER

# marque : domaines officiels de cette marque.
# Pour une marque locale, ajouter AUSSI ses domaines officiels, apres les avoir verifies
# sur le site officiel. Exemple : MARQUES["nexttel"] = {"nexttel.cm"}
# Les grandes marques internationales ont un ensemble vide : leurs domaines officiels
# sont deja dans la liste blanche des sites tres populaires.
MARQUES = {
    "orange": {"orange.cm"},
    "mtn": {"mtn.cm"},
    "camtel": {"camtel.cm"},
    "google": set(), "facebook": set(), "apple": set(), "microsoft": set(),
    "paypal": set(), "amazon": set(), "netflix": set(), "instagram": set(),
    "whatsapp": set(), "linkedin": set(), "dropbox": set(), "binance": set(),
    "westernunion": set(), "moneygram": set(),
}

# Les faux sites remplacent souvent des lettres par des chiffres : g00gle, paypa1...
_CHIFFRES_EN_LETTRES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s"})


def _niveau(risque):
    if risque < SEUIL_VERIFIER:
        return "Plutot sur"
    if risque < SEUIL_DANGER:
        return "A verifier"
    return "Dangereux"


def analyser_final(url, modele, liste_blanche):
    """Renvoie (niveau, risque en %, liste de raisons)."""
    h = (_parse(url).hostname or "").lower()
    if "." not in h:
        return "Adresse invalide", None, []

    officiels = set().union(*MARQUES.values())
    if est_connu(url, liste_blanche | officiels):
        return "Sur (site connu ou officiel)", 0, ["domaine officiel ou tres populaire"]

    _, risque = analyser(url, modele, liste_blanche)
    raisons = []

    # On regarde aussi ce qui precede un eventuel "@" : google.com@faux-site.xyz
    h_lisible = _parse(url).netloc.lower().translate(_CHIFFRES_EN_LETTRES)
    for marque in MARQUES:
        if marque in h_lisible:
            raisons.append("contient le nom de la marque '" + marque + "' sans etre son site officiel")
            risque = max(risque, SEUIL_DANGER + 5)
            break

    if risque >= SEUIL_DANGER and not raisons:
        raisons.append("le nom de domaine ressemble a ceux de faux sites connus")
    if risque < SEUIL_VERIFIER:
        raisons.append("rien de suspect dans le nom de domaine, mais le contenu du site n'est pas verifie")
    return _niveau(risque), risque, raisons
