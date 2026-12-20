"""Application web : detection de sites de phishing a partir de l'adresse.

Lancement local :  streamlit run app.py
Fichiers necessaires dans le meme dossier :
  app.py, phishing_features.py, detecteur2.py, usurpation.py,
  modele_v4.joblib, liste_blanche.csv
"""
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

from usurpation import analyser_final

DOSSIER = Path(__file__).parent

# A mettre a jour avec TES resultats du dernier entrainement (voir l'affichage de entrainer()).
PERF_DETECTION = "63 %"       # part des faux sites recents detectes
PERF_FAUSSES_ALERTES = "15 %"  # part des sites legitimes accuses a tort

st.set_page_config(page_title="Détecteur de phishing", page_icon="🛡️")


@st.cache_resource
def charger():
    modele = joblib.load(DOSSIER / "modele_v4.joblib")
    liste = set(pd.read_csv(DOSSIER / "liste_blanche.csv", header=None)[0].astype(str))
    return modele, liste


# niveau renvoye par analyser_final -> (affichage, titre)
AFFICHAGE = {
    "Sur (site connu ou officiel)": (st.success, "✅ Site connu ou officiel"),
    "Plutot sur": (st.success, "🟢 Plutôt sûr"),
    "A verifier": (st.warning, "🟠 À vérifier avec prudence"),
    "Dangereux": (st.error, "🔴 Dangereux : ne saisis aucune information"),
    "Adresse invalide": (st.info, "Adresse invalide"),
}

st.title("🛡️ Détecteur de phishing")
st.write(
    "Colle l'adresse d'un site (par exemple celle d'un lien reçu par SMS ou WhatsApp) "
    "pour savoir si elle ressemble à un faux site. **Ne clique pas dessus avant.**"
)

with st.form("formulaire"):
    adresse = st.text_input("Adresse du site", placeholder="exemple : orange-money-verif.xyz/login")
    envoye = st.form_submit_button("Analyser")

if envoye:
    if not adresse.strip():
        st.info("Colle d'abord une adresse.")
    else:
        modele, liste_blanche = charger()
        niveau, risque, raisons = analyser_final(adresse, modele, liste_blanche)
        afficher, titre = AFFICHAGE.get(niveau, (st.info, niveau))
        afficher(titre)
        if risque is not None and not niveau.startswith("Sur"):
            st.progress(min(max(risque, 0), 100) / 100)
            st.write("Indice de risque : **" + str(risque) + " / 100** (indicatif : ce n'est pas une probabilité exacte)")
        for raison in raisons:
            st.write("- " + raison)

st.divider()
st.subheader("À retenir")
st.write(
    "- Ne donne **jamais** ton code PIN, ton mot de passe ou un code reçu par SMS "
    "(Orange Money, MTN MoMo, banque) à travers un lien.\n"
    "- En cas de doute, ouvre l'application officielle ou tape toi-même l'adresse du site."
)

with st.expander("Comment ça marche, et quelles sont les limites ?"):
    st.write(
        "L'outil lit **uniquement le texte de l'adresse** : il ne visite jamais le site. "
        "Il combine un modèle de machine learning (forêt aléatoire), une liste de sites très "
        "populaires, et une règle qui repère les adresses utilisant le nom d'une marque connue "
        "(Orange, MTN, Camtel, Google...) sans être son site officiel."
    )
    st.write(
        "Lors de nos tests sur des faux sites récents, il en détectait environ **"
        + PERF_DETECTION
        + "**, et accusait à tort environ **"
        + PERF_FAUSSES_ALERTES
        + "** de sites légitimes. Il peut donc se tromper dans les deux sens : "
        "un faux site peut passer, un vrai site peut être signalé. "
        "Un résultat « plutôt sûr » ne garantit pas que le contenu du site est honnête."
    )

st.caption("Projet académique de détection de phishing par machine learning.")
