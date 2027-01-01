"""Génère la base SQLite du cœur de réseau simulé (données 100 % synthétiques).

    python simulator/generate.py [-n 10000]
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
MERCHANTS = ["Epicerie Demo", "Facture Demo", "Boutique Demo"]
CAMPAIGNS = [
    "Amende routiere non payee de {amt} DT. Reglez maintenant: http://amende-tn.online/p",
    "3andek colis mahbous, khaless {amt} DT men hna http://poste-colis.top",
    "عندك خطية مرورية، خلصها من هنا http://mukhalafa-tn.site",
]

SCHEMA = """
DROP TABLE IF EXISTS subscribers;
DROP TABLE IF EXISTS sim_history;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS sms_log;
DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS fraud_labels;
CREATE TABLE subscribers (msisdn TEXT PRIMARY KEY, created_at TEXT, region_habituelle TEXT,
                          contact_changed_at TEXT);
CREATE TABLE sim_history (msisdn TEXT, iccid TEXT, activated_at TEXT, channel TEXT,
                          region_demande TEXT, procedure_minutes INTEGER);
CREATE TABLE sessions (msisdn TEXT, ip_address TEXT, started_at TEXT, ended_at TEXT);
CREATE TABLE sms_log (msisdn TEXT, sender TEXT, body TEXT, received_at TEXT, is_auth_code INTEGER);
CREATE TABLE transactions (msisdn TEXT, amount REAL, merchant TEXT, requested_at TEXT,
                           status TEXT);
CREATE INDEX sim_history_msisdn ON sim_history (msisdn, activated_at);
CREATE INDEX sessions_ip ON sessions (ip_address);
CREATE INDEX sms_msisdn ON sms_log (msisdn, received_at);
-- Vérité terrain pour les mesures : les API ne doivent jamais lire cette table.
CREATE TABLE fraud_labels (msisdn TEXT PRIMARY KEY, is_fraud INTEGER);
"""


def to_iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def ip_of(index):
    return f"10.{index >> 16 & 255}.{index >> 8 & 255}.{index & 255}"


def scenario(rng, index, now):
    """Décrit le changement de SIM d'un abonné, ou None s'il n'y en a pas.

    Les distributions des cas frauduleux et légitimes se chevauchent volontairement.
    """
    draw = rng.random()
    if index == 1:
        return None
    if index == 2:      # démonstration : fraude en cours
        return dict(fraud=True, age=timedelta(minutes=30), contact_days=2, other_region=True,
                    inactive_days=120, codes=3, minutes=4, transfer=False)
    if index == 3:      # démonstration : changement légitime ancien
        return dict(fraud=False, age=timedelta(hours=100), contact_days=None, other_region=False,
                    inactive_days=1, codes=0, minutes=25, transfer=False)
    if draw < 0.02:
        return dict(fraud=True,
                    age=timedelta(hours=rng.randint(3, 600)),
                    contact_days=rng.randint(0, 10) if rng.random() < 0.7 else None,
                    other_region=rng.random() < 0.7,
                    inactive_days=rng.randint(0, 200) if rng.random() < 0.6 else rng.randint(0, 5),
                    codes=rng.choices([0, 2, 3, 4, 6], [10, 10, 30, 30, 20])[0],
                    minutes=rng.randint(2, 20),
                    transfer=rng.random() < 0.9)
    if draw < 0.12:
        return dict(fraud=False,
                    age=timedelta(hours=rng.randint(3, 24 * 300)),
                    contact_days=rng.randint(0, 30) if rng.random() < 0.1 else None,
                    other_region=rng.random() < 0.12,
                    inactive_days=rng.randint(0, 150) if rng.random() < 0.15 else rng.randint(0, 4),
                    codes=rng.choices([0, 1, 2, 3, 4], [50, 25, 13, 8, 4])[0],
                    minutes=rng.randint(8, 45),
                    transfer=rng.random() < 0.3)
    return None


def generate(db_path=DEFAULT_DB, count=10000, seed=42):
    """Crée (ou remplace) la base. Les dates sont relatives à l'instant présent.

    Numéros fixes pour la démonstration :
      +21600000001  jamais changé de SIM
      +21600000002  SIM changée il y a 30 minutes, suivie d'une rafale de codes (fraude)
      +21600000003  SIM changée il y a 100 heures (légitime)
    """
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(db_path)) as db, db:
        db.executescript(SCHEMA)

        def sms(msisdn, sender, body, moment, is_code):
            db.execute("INSERT INTO sms_log VALUES (?, ?, ?, ?, ?)",
                       (msisdn, sender, body, to_iso(moment), is_code))

        def transfer(msisdn, moment):
            db.execute("INSERT INTO transactions VALUES (?, ?, ?, ?, ?)",
                       (msisdn, rng.randint(20, 3000), rng.choice(MERCHANTS), to_iso(moment),
                        "accepted"))

        for i in range(1, count + 1):
            # Préfixe +216 00 : non attribué, aucun risque de viser un vrai numéro.
            msisdn = f"+216{i:08d}"
            region = rng.choice(REGIONS)
            created = now - timedelta(days=rng.randint(400, 3000))
            swap = scenario(rng, i, now)
            sims = [(created, "boutique", region, rng.randint(10, 40))]
            session_start = now - timedelta(hours=rng.randint(1, 72))
            contact_changed = None

            if swap:
                activated = now - swap["age"]
                request_region = region
                if swap["other_region"]:
                    request_region = rng.choice([r for r in REGIONS if r != region])
                sims.append((activated, rng.choice(CHANNELS), request_region, swap["minutes"]))
                if swap["contact_days"] is not None:
                    contact_changed = activated - timedelta(days=swap["contact_days"])
                # Ancienne session : se termine avant le changement de SIM.
                last_seen = activated - timedelta(days=swap["inactive_days"], minutes=5)
                db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)",
                           (msisdn, ip_of(i + count), to_iso(last_seen - timedelta(hours=2)),
                            to_iso(last_seen)))
                session_start = activated + timedelta(minutes=2)
                for code in range(swap["codes"]):
                    sms(msisdn, "BANQUE", "Votre code de confirmation (fictif)",
                        activated + timedelta(minutes=3 + code), 1)
                if swap["transfer"]:
                    transfer(msisdn, activated + timedelta(minutes=12))
            elif rng.random() < 0.15:
                # Activité ordinaire, parfois avec une rafale de codes sans fraude.
                moment = now - timedelta(hours=rng.randint(3, 500))
                for code in range(rng.choices([1, 3], [90, 10])[0]):
                    sms(msisdn, "BANQUE", "Votre code de confirmation (fictif)",
                        moment + timedelta(minutes=code), 1)
                transfer(msisdn, moment + timedelta(minutes=5))

            db.execute("INSERT INTO subscribers VALUES (?, ?, ?, ?)",
                       (msisdn, to_iso(created), region,
                        to_iso(contact_changed) if contact_changed else None))
            for rank, (activated, channel, request_region, minutes) in enumerate(sims):
                db.execute("INSERT INTO sim_history VALUES (?, ?, ?, ?, ?, ?)",
                           (msisdn, f"899999{i:010d}{rank:03d}", to_iso(activated), channel,
                            request_region, minutes))
            db.execute("INSERT INTO sessions VALUES (?, ?, ?, NULL)",
                       (msisdn, ip_of(i), to_iso(session_start)))
            db.execute("INSERT INTO fraud_labels VALUES (?, ?)",
                       (msisdn, int(bool(swap and swap["fraud"]))))

        # Campagnes de smishing : même texte, montants différents, beaucoup de destinataires.
        for number, template in enumerate(CAMPAIGNS):
            start = now - timedelta(days=number + 1)
            recipients = rng.sample(range(1, count + 1), min(count, 60))
            for rank, i in enumerate(recipients):
                sms(f"+216{i:08d}", "SMS-INFO", template.format(amt=rng.randint(20, 90)),
                    start + timedelta(seconds=20 * rank), 0)
    return db_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Génère la base simulée THIQA.")
    parser.add_argument("-n", "--count", type=int, default=10000, help="nombre d'abonnés")
    args = parser.parse_args()
    print(f"{args.count} abonnés synthétiques -> {generate(count=args.count)}")
