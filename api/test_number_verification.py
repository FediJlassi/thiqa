"""Tests de l'API Number Verification : python -m api.test_number_verification"""
import hashlib
import os
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from api import auth
from api.main import app
from simulator.generate import generate, ip_of

STABLE, FRAUD = "+21600000001", "+21600000002"

with tempfile.TemporaryDirectory() as folder:
    os.environ["THIQA_DB"] = str(generate(Path(folder) / "test.db", count=20))
    client = TestClient(app)

    def authorize(device_ip, scope="number-verification:verify", redirect=auth.REDIRECT_URI):
        return client.get("/authorize", follow_redirects=False,
                          headers={"X-Simulated-Device-IP": device_ip},
                          params={"client_id": auth.CLIENT_ID, "redirect_uri": redirect,
                                  "scope": f"openid {auth.PURPOSE} {scope}", "state": "s1"})

    def query(response):
        return {k: v[0] for k, v in parse_qs(urlsplit(response.headers["location"]).query).items()}

    def exchange(code):
        return client.post("/token", auth=(auth.CLIENT_ID, auth.CLIENT_SECRET),
                           data={"grant_type": "authorization_code", "code": code,
                                 "redirect_uri": auth.REDIRECT_URI})

    def headers(device_ip, scope="number-verification:verify"):
        code = query(authorize(device_ip, scope))["code"]
        return {"Authorization": f"Bearer {exchange(code).json()['access_token']}"}

    def verify(device_ip, **body):
        return client.post("/number-verification/v2/verify", json=body, headers=headers(device_ip))

    assert verify(ip_of(1), phoneNumber=STABLE).json() == {"devicePhoneNumberVerified": True}
    assert verify(ip_of(1), phoneNumber=FRAUD).json() == {"devicePhoneNumberVerified": False}
    digest = hashlib.sha256(STABLE.encode()).hexdigest()
    assert verify(ip_of(1), hashedPhoneNumber=digest).json() == {"devicePhoneNumberVerified": True}
    # Après un SIM swap, le fraudeur détient la session : true est la réponse attendue.
    assert verify(ip_of(2), phoneNumber=FRAUD).json() == {"devicePhoneNumberVerified": True}

    for body in ({}, {"phoneNumber": STABLE, "hashedPhoneNumber": digest},
                 {"phoneNumber": STABLE, "extra": 1}, {"phoneNumber": None}):
        response = verify(ip_of(1), **body)
        assert response.status_code == 400 and response.json()["code"] == "INVALID_ARGUMENT"

    once = headers(ip_of(1), "number-verification:device-phone-number:read")
    url = "/number-verification/v2/device-phone-number"
    assert client.get(url, headers=once).json() == {"devicePhoneNumber": STABLE}
    assert client.get(url, headers=once).status_code == 401           # jeton à usage unique
    assert client.get(url, headers=headers(ip_of(1))).status_code == 403

    assert query(authorize("192.0.2.1"))["error"] == "access_denied"  # pas sur le réseau
    assert authorize(ip_of(1), redirect="http://evil.example/x").status_code == 400
    code = query(authorize(ip_of(1)))["code"]
    assert exchange(code).status_code == 200
    assert exchange(code).json() == {"error": "invalid_grant"}        # code à usage unique

print("tous les tests passent")
