"""Fausse application bancaire : consomme les API CAMARA avant un virement.

    uvicorn bank.app:app --port 8002      (les API doivent tourner sur 8001)

Raccourcis de simulation : la banque lit dans la base l'adresse réseau de l'appareil (dans la
réalité, le réseau la connaît) et y enregistre les virements.
"""
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, urlsplit

import httpx
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from api import auth
from simulator.generate import DEFAULT_DB

# La politique appartient à la banque : les API ne renvoient que des faits.
MAX_AGE_HOURS = 48

api_client = httpx.Client(base_url=os.environ.get("API_URL", "http://127.0.0.1:8001"), timeout=3)

app = FastAPI(title="Banque de démonstration")


class Transfer(BaseModel):
    phoneNumber: str
    amount: float = Field(gt=0, allow_inf_nan=False)
    device: Literal["holder", "other"] = "holder"


class Decision(BaseModel):
    id: int
    phoneNumber: str
    approved: bool


def database(sql, params=()):
    path = os.environ.get("THIQA_DB", str(DEFAULT_DB))
    with closing(sqlite3.connect(f"file:{path}?mode=rw", uri=True)) as db, db:
        cursor = db.execute(sql, params)
        return cursor.fetchall(), cursor.lastrowid, cursor.rowcount


def token(**form):
    response = api_client.post("/token", auth=(auth.CLIENT_ID, auth.CLIENT_SECRET), data=form)
    response.raise_for_status()
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def number_verified(phone_number, device_ip):
    redirect = api_client.get(
        "/authorize", follow_redirects=False, headers={"X-Simulated-Device-IP": device_ip},
        params={"client_id": auth.CLIENT_ID, "redirect_uri": auth.REDIRECT_URI,
                "scope": f"openid {auth.PURPOSE} number-verification:verify"})
    code = parse_qs(urlsplit(redirect.headers["location"]).query)["code"][0]
    headers = token(grant_type="authorization_code", code=code, redirect_uri=auth.REDIRECT_URI)
    response = api_client.post("/number-verification/v2/verify", headers=headers,
                               json={"phoneNumber": phone_number})
    response.raise_for_status()
    return response.json()["devicePhoneNumberVerified"]


def sim_swapped(phone_number):
    headers = token(grant_type="client_credentials", scope=f"{auth.PURPOSE} sim-swap:check")
    response = api_client.post("/sim-swap/v1/check", headers=headers,
                               json={"phoneNumber": phone_number, "maxAge": MAX_AGE_HOURS})
    response.raise_for_status()
    return response.json()["swapped"]


def answer(status, message):
    return {"status": status, "message": message}


@app.get("/")
def home():
    return FileResponse(Path(__file__).with_name("index.html"))


@app.get("/phone")
def phone():
    return FileResponse(Path(__file__).with_name("phone.html"))


@app.post("/transfer")
def transfer(request: Transfer):
    comparison = "=" if request.device == "holder" else "!="
    rows = database(f"SELECT ip_address FROM sessions WHERE msisdn {comparison} ? "
                    "AND ended_at IS NULL ORDER BY msisdn LIMIT 1", (request.phoneNumber,))[0]
    try:
        if not number_verified(request.phoneNumber, rows[0][0]):
            status = answer("refused", "Virement refusé : cet appareil n'utilise pas votre numéro.")
        elif sim_swapped(request.phoneNumber):
            status = answer("refused", "Virement refusé : la carte SIM a changé depuis moins de "
                                       f"{MAX_AGE_HOURS} h.")
        else:
            status = answer("pending", "Approuvez le virement sur votre téléphone.")
    except (httpx.HTTPError, KeyError, ValueError, IndexError):
        # En cas de doute (API en panne, numéro inconnu), aucun virement.
        return answer("refused", "Vérification impossible : virement non effectué.")
    database("INSERT INTO transactions VALUES (?, ?, ?, ?, ?)",
             (request.phoneNumber, request.amount, "Virement démo",
              datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), status["status"]))
    return status


@app.get("/pending")
def pending(phoneNumber: str):
    rows = database("SELECT rowid, amount FROM transactions WHERE msisdn = ? "
                    "AND status = 'pending' ORDER BY rowid", (phoneNumber,))[0]
    return [{"id": rowid, "amount": amount} for rowid, amount in rows]


@app.post("/decision")
def decision(request: Decision):
    status = "accepted" if request.approved else "rejected"
    changed = database("UPDATE transactions SET status = ? WHERE rowid = ? AND msisdn = ? "
                       "AND status = 'pending'", (status, request.id, request.phoneNumber))[2]
    return {"updated": changed == 1}
