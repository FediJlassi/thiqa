"""Tableau de bord analyste : incidents corrélés et campagnes.

    uvicorn dashboard.app:app --port 8003
"""
from pathlib import Path

import joblib
from fastapi import FastAPI
from fastapi.responses import FileResponse

from detection import network_data
from detection.campaign import find_campaigns
from detection.sim_model import MODEL_PATH, explain
from detection.sim_risk import score_sim_request

app = FastAPI(title="THIQA - tableau de bord")


def load_model():
    """La forêt aléatoire si elle est disponible, sinon None (les règles prennent le relais)."""
    try:
        return joblib.load(MODEL_PATH) if MODEL_PATH.exists() else None
    except ImportError:
        return None


def assess(model, change):
    if model is not None:
        return {"method": "forest", **explain(model, change)}
    return {"method": "rules", **score_sim_request(change)}


@app.get("/")
def home():
    return FileResponse(Path(__file__).with_name("index.html"))


@app.get("/incidents")
def incidents():
    model = load_model()
    latest_change = {c["msisdn"]: c for c in network_data.sim_changes()}
    found = sorted(network_data.incidents(), key=lambda i: i["opened_at"], reverse=True)
    result = []
    for incident in found[:20]:
        change = latest_change.get(incident["msisdn"])
        result.append({
            "msisdn": incident["msisdn"],
            "openedAt": incident["opened_at"],
            "events": [{"type": kind, "at": at} for kind, at in incident["events"]],
            "simChange": assess(model, change) if change else None,
        })
    return {"total": len(found), "incidents": result}


@app.get("/campaigns")
def campaigns():
    rows = network_data.query(
        "SELECT msisdn, sender, body, received_at FROM sms_log WHERE is_auth_code = 0")
    return find_campaigns([(m, s, b, network_data.parse(at)) for m, s, b, at in rows])
