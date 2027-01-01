"""Corrélateur de THIQA : fenêtre glissante indexée par numéro de ligne.

Un incident quand un changement de SIM, une rafale de codes puis un virement se suivent en
moins de 2 heures. Un seul incident consolidé par ligne et par fenêtre.
"""
from collections import defaultdict
from datetime import timedelta

WINDOW = timedelta(hours=2)
BURST_WINDOW = timedelta(minutes=10)
BURST_SIZE = 3


class Correlator:
    def __init__(self):
        self.events = defaultdict(list)     # ligne -> [(type, instant)]
        self.open = {}                      # ligne -> incident en cours
        self.incidents = []

    def add(self, line, kind, instant):
        """Ajoute un événement (dans l'ordre chronologique). Rend l'incident touché ou None."""
        recent = [e for e in self.events[line] if instant - e[1] < WINDOW]
        recent.append((kind, instant))
        self.events[line] = recent

        incident = self.open.get(line)
        if incident and instant - incident["opened_at"] < WINDOW:
            incident["events"].append((kind, instant))
            return incident

        kinds = {k for k, _ in recent}
        codes = sorted(t for k, t in recent if k == "auth_code")
        burst = any(codes[i + BURST_SIZE - 1] - codes[i] <= BURST_WINDOW
                    for i in range(len(codes) - BURST_SIZE + 1))
        if kind == "transfer" and "sim_changed" in kinds and burst:
            incident = {"msisdn": line, "opened_at": instant, "events": list(recent)}
            self.open[line] = incident
            self.incidents.append(incident)
            return incident
        return None
