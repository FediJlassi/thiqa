"""Test de bout en bout banque -> API -> base -> tableau de bord : python -m bank.test_app"""
import os
import tempfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

import bank.app
from api.main import app as camara_api
from dashboard.app import app as dashboard_app
from simulator.generate import generate

with tempfile.TemporaryDirectory() as folder:
    os.environ["THIQA_DB"] = str(generate(Path(folder) / "test.db", count=100))
    bank.app.api_client = TestClient(camara_api)
    client = TestClient(bank.app.app)
    dashboard = TestClient(dashboard_app)

    def send(number, amount=1500, device="holder"):
        return client.post("/transfer", json={"phoneNumber": number, "amount": amount,
                                              "device": device}).json()["status"]

    def in_incidents(number):
        return number in [i["msisdn"] for i in dashboard.get("/incidents").json()["incidents"]]

    assert send("+21600000001") == "pending"                   # SIM stable
    assert send("+21600000001", device="other") == "refused"   # mauvais appareil
    assert send("+21600000003") == "pending"                   # changée il y a 100 h
    assert not in_incidents("+21600000002")
    assert send("+21600000002") == "refused"                   # changée il y a 30 minutes
    assert in_incidents("+21600000002")                        # un incident apparaît
    assert send("+21699999999") == "refused"                   # numéro inconnu

    request = client.get("/pending", params={"phoneNumber": "+21600000001"}).json()[0]
    body = {"id": request["id"], "phoneNumber": "+21600000001", "approved": True}
    assert client.post("/decision", json=body).json() == {"updated": True}
    assert client.post("/decision", json=body).json() == {"updated": False}

    for path in ("/", "/phone"):
        assert client.get(path).status_code == 200
    assert dashboard.get("/").status_code == 200
    assert dashboard.get("/campaigns").json()

    # API injoignable : le virement ne passe pas.
    bank.app.api_client = httpx.Client(base_url="http://127.0.0.1:1", timeout=1)
    assert send("+21600000001") == "refused"

print("tous les tests passent")
