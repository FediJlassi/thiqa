"""Lit la base simulée pour le modèle, le corrélateur et le tableau de bord.

Ne lit jamais fraud_labels, sauf via labels() réservé à l'entraînement et aux mesures.
"""
import os
import sqlite3
from collections import defaultdict
from contextlib import closing
from datetime import datetime

from detection.correlator import Correlator
from simulator.generate import DEFAULT_DB


def parse(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def query(sql):
    path = os.environ.get("THIQA_DB", str(DEFAULT_DB))
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        return db.execute(sql).fetchall()


def labels():
    return {m: bool(f) for m, f in query("SELECT msisdn, is_fraud FROM fraud_labels")}


def sim_changes():
    """Un dictionnaire par changement de SIM (la première activation est exclue)."""
    subscribers = {m: (region, contact) for m, region, contact in query(
        "SELECT msisdn, region_habituelle, contact_changed_at FROM subscribers")}
    ended, codes = defaultdict(list), defaultdict(list)
    for msisdn, end in query("SELECT msisdn, ended_at FROM sessions WHERE ended_at IS NOT NULL"):
        ended[msisdn].append(parse(end))
    for msisdn, at in query("SELECT msisdn, received_at FROM sms_log WHERE is_auth_code = 1"):
        codes[msisdn].append(parse(at))

    changes, seen = [], set()
    for msisdn, at, region, minutes in query(
            "SELECT msisdn, activated_at, region_demande, procedure_minutes "
            "FROM sim_history ORDER BY msisdn, activated_at"):
        if msisdn not in seen:
            seen.add(msisdn)
            continue
        activated = parse(at)
        usual_region, contact = subscribers[msisdn]
        before = [end for end in ended[msisdn] if end <= activated]
        changes.append({
            "msisdn": msisdn,
            "activated_at": activated,
            "contact_changed_days_ago": (activated - parse(contact)).days if contact else None,
            "region": region,
            "known_regions": [usual_region],
            "days_since_last_activity": (activated - max(before)).days if before else None,
            "auth_codes_first_hour": sum(0 <= (c - activated).total_seconds() <= 3600
                                         for c in codes[msisdn]),
            "procedure_minutes": minutes,
        })
    return changes


def incidents():
    """Rejoue tous les événements de la base dans le corrélateur."""
    events = [(c["activated_at"], c["msisdn"], "sim_changed") for c in sim_changes()]
    events += [(parse(at), m, "auth_code") for m, at in query(
        "SELECT msisdn, received_at FROM sms_log WHERE is_auth_code = 1")]
    events += [(parse(at), m, "transfer") for m, at in query(
        "SELECT msisdn, requested_at FROM transactions")]
    correlator = Correlator()
    for instant, msisdn, kind in sorted(events):
        correlator.add(msisdn, kind, instant)
    return correlator.incidents
