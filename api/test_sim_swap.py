"""Tests de l'API SIM Swap : python -m api.test_sim_swap"""
import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from api import auth
from api.main import app
from simulator.generate import generate

STABLE, FRAUD, OLD_SWAP = "+21600000001", "+21600000002", "+21600000003"

with tempfile.TemporaryDirectory() as folder:
    os.environ["THIQA_DB"] = str(generate(Path(folder) / "test.db", count=20))
    client = TestClient(app)

    def token(scope, secret=auth.CLIENT_SECRET):
        return client.post("/token", auth=(auth.CLIENT_ID, secret),
                           data={"grant_type": "client_credentials", "scope": scope})

    full = token(f"openid {auth.PURPOSE} sim-swap").json()["access_token"]
    headers = {"Authorization": f"Bearer {full}"}

    def check(**body):
        return client.post("/sim-swap/v1/check", json=body, headers=headers)

    def expect_error(response, status, code):
        assert response.status_code == status, response.text
        assert set(response.json()) == {"status", "code", "message"}, response.text
        assert response.json()["code"] == code, response.text

    # Les réponses ne contiennent que les champs CAMARA.
    assert check(phoneNumber=STABLE).json() == {"swapped": False}
    assert check(phoneNumber=FRAUD, maxAge=48).json() == {"swapped": True}
    # maxAge vaut 240 heures par défaut.
    assert check(phoneNumber=OLD_SWAP).json() == {"swapped": True}
    assert check(phoneNumber=OLD_SWAP, maxAge=48).json() == {"swapped": False}

    # retrieve-date : date du dernier changement, sinon date de première activation.
    for number in (STABLE, FRAUD):
        body = client.post("/sim-swap/v1/retrieve-date", json={"phoneNumber": number},
                           headers=headers).json()
        assert list(body) == ["latestSimChange"] and body["latestSimChange"].endswith("Z"), body

    for bad in ({"maxAge": 0}, {"maxAge": 2401}, {"maxAge": "48"}, {"phoneNumber": "0021600000001"}):
        expect_error(check(**{"phoneNumber": STABLE, **bad}), 400, "INVALID_ARGUMENT")
    expect_error(check(), 422, "UNIDENTIFIABLE_PHONE_NUMBER")
    expect_error(check(phoneNumber="+21699999999"), 404, "NOT_FOUND")

    # Authentification et portées.
    expect_error(client.post("/sim-swap/v1/check", json={"phoneNumber": STABLE}),
                 401, "UNAUTHENTICATED")
    only_date = token(f"{auth.PURPOSE} sim-swap:retrieve-date").json()["access_token"]
    expect_error(client.post("/sim-swap/v1/check", json={"phoneNumber": STABLE},
                             headers={"Authorization": f"Bearer {only_date}"}),
                 403, "PERMISSION_DENIED")
    assert token("sim-swap:check").json() == {"error": "invalid_scope"}          # sans finalité
    assert token(f"{auth.PURPOSE} number-verification:verify").status_code == 400
    assert token(f"{auth.PURPOSE} sim-swap", secret="faux").status_code == 401

    response = client.post("/sim-swap/v1/check", json={"phoneNumber": STABLE},
                           headers={**headers, "x-correlator": "demo-123"})
    assert response.headers["x-correlator"] == "demo-123"

print("tous les tests passent")
