"""Entrainement du modele de detection de phishing au niveau du nom de domaine.

Utilisation dans Colab :
    from entrainement import entrainer
    rf4 = entrainer(df, phish, tranco)

df     : le dataset d'origine (colonnes 'url' et 'status')
phish  : la liste des adresses recentes de faux sites (OpenPhish)
tranco : le tableau Tranco (colonnes 'rang' et 'domaine')
"""
import random
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from phishing_features import extraire_features2
from detecteur2 import adresse_modele

# Sous-domaines courants des vrais sites. Sans eux, le modele apprendrait que
# "avoir un sous-domaine" = phishing, car les domaines Tranco n'en ont pas.
PREFIXES = ["mail", "m", "blog", "shop", "support", "portail", "app", "my",
            "webmail", "client", "docs", "help"]


def _avec_sous_domaine(domaine, rng, proba=0.3):
    if rng.random() < proba:
        return "https://" + rng.choice(PREFIXES) + "." + domaine
    return "https://" + domaine


def _features(urls):
    return pd.DataFrame([extraire_features2(u) for u in urls])


def entrainer(df, phish, tranco, graine=1):
    rng = random.Random(graine)

    vieux_phish = [adresse_modele(u) for u in df[df["status"] == "phishing"]["url"]]
    neuf_phish = [adresse_modele(u) for u in phish]

    est_cm = tranco["domaine"].str.endswith(".cm")
    cm = list(tranco[est_cm]["domaine"].sample(frac=1, random_state=graine))
    n_train = len(vieux_phish)
    n_test = 300
    autres = list(tranco[~est_cm]["domaine"].sample(n_train + n_test, random_state=graine))
    n_cm = len(cm) // 2

    legit_train = [_avec_sous_domaine(d, rng) for d in autres[:n_train] + cm[:n_cm]]
    legit_test = [_avec_sous_domaine(d, rng) for d in autres[n_train:]]
    cm_test = [_avec_sous_domaine(d, rng) for d in cm[n_cm:]]

    X = _features(vieux_phish + legit_train)
    y = [1] * len(vieux_phish) + [0] * len(legit_train)
    modele = RandomForestClassifier(random_state=42).fit(X, y)

    def taux(urls):
        return round(float(modele.predict(_features(urls)).mean()), 3)

    print("entrainement :", len(vieux_phish), "faux sites,", len(legit_train), "sites legitimes")
    print("test :", len(neuf_phish), "faux sites recents,", len(legit_test), "legitimes,", len(cm_test), "en .cm")
    print("faux sites recents detectes :", taux(neuf_phish))
    print("legitimes pris pour du phishing :", taux(legit_test))
    print("sites .cm pris pour du phishing :", taux(cm_test))
    return modele
