"""Mesure la détection sur une base synthétique neuve et écrit MEASURES.md : python measure.py"""
import os
import tempfile
from datetime import date
from pathlib import Path

from detection import network_data
from detection.sim_model import explain, split, train
from detection.sim_risk import score_sim_request
from simulator.generate import generate


def rates(truth, flagged):
    frauds = sum(truth)
    legit = len(truth) - frauds
    hits = sum(t and f for t, f in zip(truth, flagged))
    false = sum(f and not t for t, f in zip(truth, flagged))
    return f"| {hits}/{frauds} ({hits / frauds:.0%}) | {false}/{legit} ({false / legit:.1%}) |"


with tempfile.TemporaryDirectory() as folder:
    os.environ["THIQA_DB"] = str(generate(Path(folder) / "measure.db"))
    changes = network_data.sim_changes()
    truth = network_data.labels()
    lines = sorted(truth)
    alerted = {i["msisdn"] for i in network_data.incidents()}

    try:
        model = train(save=False)
        _, changes, _, _ = split(network_data.sim_changes())
        forest = rates([truth[c["msisdn"]] for c in changes],
                       [explain(model, c)["score"] >= 0.5 for c in changes])
    except ImportError:
        forest = "| non mesurée (bibliothèque bloquée) | non mesurées |"
    y_test = [truth[c["msisdn"]] for c in changes]
    rules = [score_sim_request(c)["action"] == "enhanced_verification" for c in changes]
    report = f"""# Mesures

Générées le {date.today():%d/%m/%Y} par `python measure.py`.

**Limite à dire clairement :** toutes les données sont synthétiques, produites par
`simulator/generate.py`. Ces chiffres montrent que la chaîne fonctionne ; ils ne prédisent
pas les performances sur un réseau réel.

| Détecteur | Fraudes détectées | Fausses alertes |
|---|---|---|
| Règles (changements de SIM) {rates(y_test, rules)}
| Forêt aléatoire (mêmes cas que les règles) {forest}
| Corrélateur (toutes les lignes) {rates([truth[m] for m in lines], [m in alerted for m in lines])}

Le corrélateur ne peut signaler qu'une fraude qui va jusqu'au virement après une rafale de
codes : il complète le score, il ne le remplace pas.
"""
Path("MEASURES.md").write_text(report, encoding="utf-8")
print(report)
