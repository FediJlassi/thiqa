"""Tests du corrélateur et de la détection de campagne : python -m detection.test_correlator"""
from datetime import datetime, timedelta

from detection.campaign import find_campaigns
from detection.correlator import Correlator

T0 = datetime(2027, 1, 1, 12, 0)


def run(events):
    correlator = Correlator()
    for kind, minute in events:
        correlator.add("A", kind, T0 + timedelta(minutes=minute))
    return correlator.incidents


ATTACK = [("sim_changed", 0), ("auth_code", 3), ("auth_code", 4), ("auth_code", 5), ("transfer", 10)]
assert len(run(ATTACK)) == 1
assert len(run(ATTACK + [("transfer", 12)])) == 1                          # consolidé
assert run(ATTACK[1:]) == []                                               # sans changement de SIM
assert run(ATTACK[:2] + ATTACK[-1:]) == []                                 # sans rafale
assert run(ATTACK[:-1] + [("transfer", 130)]) == []                        # hors fenêtre

link = "Payez {} DT: http://amende-tn.online/p"
messages = [(str(i), "SMS-INFO", link.format(20 + i), T0 + timedelta(minutes=i)) for i in range(30)]
assert find_campaigns(messages)[0]["recipients"] == 30
assert find_campaigns(messages[:10]) == []
assert find_campaigns([(m, "BANQUE", b, t) for m, _, b, t in messages]) == []

print("tous les tests passent")
