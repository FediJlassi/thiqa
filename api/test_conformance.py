"""Compare les réponses des API aux définitions CAMARA officielles (api/specs/).

    python -m api.test_conformance
"""
import os
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import yaml
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator, FormatChecker

from api import auth
from api.main import app
from simulator.generate import generate, ip_of

SPECS = Path(__file__).with_name("specs")


def load(name):
    return yaml.safe_load((SPECS / name).read_text(encoding="utf-8"))


def resolve(spec, node):
    """Remplace les références internes et traduit `nullable` en JSON Schema."""
    if isinstance(node, list):
        return [resolve(spec, item) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        target = spec
        for key in node["$ref"].removeprefix("#/").split("/"):
            target = target[key]
        return resolve(spec, target)
    result = {key: resolve(spec, value) for key, value in node.items()}
    if result.get("nullable") is True and "type" in result:
        result["type"] = [result["type"], "null"]
    return result


def conforms(spec, path, method, response):
    status = str(response.status_code)
    declared = spec["paths"][path][method]["responses"]
    assert status in declared, f"{path}: statut {status} absent de la définition"
    schema = resolve(spec, declared[status])["content"]["application/json"]["schema"]
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(response.json())
    extra = set(response.json()) - set(properties(schema))
    assert not extra, f"{path}: champs hors définition {extra}"


def properties(schema):
    found = dict(schema.get("properties", {}))
    for part in schema.get("allOf", []):
        found.update(properties(part))
    return found


with tempfile.TemporaryDirectory() as folder:
    os.environ["THIQA_DB"] = str(generate(Path(folder) / "test.db", count=20))
    client = TestClient(app)
    swap = load("sim-swap.yaml")
    number = load("number-verification.yaml")

    access = client.post("/token", auth=(auth.CLIENT_ID, auth.CLIENT_SECRET),
                         data={"grant_type": "client_credentials",
                               "scope": f"{auth.PURPOSE} sim-swap"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {access}"}
    cases = [({"phoneNumber": "+21600000002"}, headers),
             ({"phoneNumber": "+21600000001", "maxAge": 0}, headers),
             ({}, headers),
             ({"phoneNumber": "+21699999999"}, headers),
             ({"phoneNumber": "+21600000001"}, {})]
    for endpoint in ("check", "retrieve-date"):
        for body, used in cases:
            if endpoint == "retrieve-date" and "maxAge" in body:
                continue
            response = client.post(f"/sim-swap/v1/{endpoint}", json=body, headers=used)
            conforms(swap, f"/{endpoint}", "post", response)

    def three_legged(scope):
        location = client.get("/authorize", follow_redirects=False,
                              headers={"X-Simulated-Device-IP": ip_of(1)},
                              params={"client_id": auth.CLIENT_ID, "scope": f"{auth.PURPOSE} {scope}",
                                      "redirect_uri": auth.REDIRECT_URI}).headers["location"]
        grant = client.post("/token", auth=(auth.CLIENT_ID, auth.CLIENT_SECRET),
                            data={"grant_type": "authorization_code",
                                  "code": parse_qs(urlsplit(location).query)["code"][0],
                                  "redirect_uri": auth.REDIRECT_URI}).json()
        return {"Authorization": f"Bearer {grant['access_token']}"}

    for body in ({"phoneNumber": "+21600000001"}, {}):
        response = client.post("/number-verification/v2/verify", json=body,
                               headers=three_legged("number-verification:verify"))
        conforms(number, "/verify", "post", response)
    url = "/number-verification/v2/device-phone-number"
    conforms(number, "/device-phone-number", "get", client.get(
        url, headers=three_legged("number-verification:device-phone-number:read")))
    conforms(number, "/device-phone-number", "get", client.get(url))

print("les réponses testées sont conformes aux définitions CAMARA")
