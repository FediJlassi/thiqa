"""Test de bout en bout banque -> API -> base : python -m bank.test_app"""
import os
import tempfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

import bank.app
from api.main import app as sim_swap_api
from simulator.generate import generate

with tempfile.TemporaryDirectory() as folder:
    os.environ["THIQA_DB"] = str(generate(Path(folder) / "test.db", count=10))
    bank.app.sim_swap_client = TestClient(sim_swap_api)
    client = TestClient(bank.app.app)

    def approved(number, amount=1500):
        return client.post("/transfer", json={"phoneNumber": number, "amount": amount}).json()["approved"]

    assert approved("+21600000001") is True      # SIM stable
    assert approved("+21600000002") is False     # changée il y a 2 h
    assert approved("+21600000003") is True      # changée il y a 100 h
    assert approved("+21699999999") is False     # numéro inconnu
    assert client.post("/transfer", json={"phoneNumber": "+21600000001", "amount": -5}).status_code == 422
    assert client.get("/").status_code == 200

    # API injoignable : le virement ne passe pas.
    bank.app.sim_swap_client = httpx.Client(base_url="http://127.0.0.1:1", timeout=1)
    assert approved("+21600000001") is False

print("tous les tests passent")
