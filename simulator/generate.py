"""Génère la base SQLite du cœur de réseau simulé (données 100 % synthétiques).

    python simulator/generate.py [-n 500]
"""
import argparse
import random
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DB = Path(__file__).with_name("data") / "thiqa.db"

REGIONS = ["Tunis", "Ariana", "Sfax", "Sousse", "Bizerte", "Gabès", "Kairouan", "Gafsa"]
CHANNELS = ["boutique", "distributeur", "en_ligne"]

SCHEMA = """
DROP TABLE IF EXISTS subscribers;
DROP TABLE IF EXISTS sim_history;
DROP TABLE IF EXISTS fraud_labels;
CREATE TABLE subscribers (msisdn TEXT PRIMARY KEY, created_at TEXT, region_habituelle TEXT);
CREATE TABLE sim_history (msisdn TEXT, iccid TEXT, activated_at TEXT, channel TEXT,
                          region_demande TEXT);
CREATE INDEX sim_history_msisdn ON sim_history (msisdn, activated_at);
-- Vérité terrain pour les mesures : l'API ne doit jamais lire cette table.
CREATE TABLE fraud_labels (msisdn TEXT PRIMARY KEY, is_fraud INTEGER);
"""


def to_iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def generate(db_path=DEFAULT_DB, count=500, seed=42):
    """Crée (ou remplace) la base. Les dates sont relatives à l'instant présent.

    Numéros fixes pour la démonstration :
      +21600000001  jamais changé de SIM
      +21600000002  SIM changée il y a 2 heures (fraude)
      +21600000003  SIM changée il y a 100 heures (légitime)
    """
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(db_path)) as db, db:
        db.executescript(SCHEMA)
        for i in range(1, count + 1):
            # Préfixe +216 00 : non attribué, aucun risque de viser un vrai numéro.
            msisdn = f"+216{i:08d}"
            region = rng.choice(REGIONS)
            created = now - timedelta(days=rng.randint(400, 3000))

            draw = rng.random()
            swap_age, is_fraud = None, 0
            if i == 2:
                swap_age, is_fraud = timedelta(hours=2), 1
            elif i == 3:
                swap_age = timedelta(hours=100)
            elif i > 3 and draw < 0.02:      # minorité frauduleuse : changement récent
                swap_age, is_fraud = timedelta(hours=rng.randint(1, 48)), 1
            elif i > 3 and draw < 0.10:      # changements légitimes, parfois récents
                swap_age = timedelta(hours=rng.randint(1, 24 * 300))

            db.execute("INSERT INTO subscribers VALUES (?, ?, ?)", (msisdn, to_iso(created), region))
            sims = [(created, "boutique", region)]
            if swap_age is not None:
                request_region = region
                if is_fraud:
                    request_region = rng.choice([r for r in REGIONS if r != region])
                sims.append((now - swap_age, rng.choice(CHANNELS), request_region))
            for rank, (activated, channel, request_region) in enumerate(sims):
                iccid = f"899999{i:010d}{rank:03d}"
                db.execute("INSERT INTO sim_history VALUES (?, ?, ?, ?, ?)",
                           (msisdn, iccid, to_iso(activated), channel, request_region))
            db.execute("INSERT INTO fraud_labels VALUES (?, ?)", (msisdn, is_fraud))
    return db_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Génère la base simulée THIQA.")
    parser.add_argument("-n", "--count", type=int, default=500, help="nombre d'abonnés")
    args = parser.parse_args()
    print(f"{args.count} abonnés synthétiques -> {generate(count=args.count)}")
