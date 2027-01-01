"""Serveur d'autorisation OAuth 2.0 minimal, pour la démonstration locale uniquement.

- client_credentials : SIM Swap (jeton à 2 acteurs).
- authorization_code : Number Verification (jeton à 3 acteurs). L'abonné est identifié
  par le réseau : ici, l'adresse IP simulée passée dans X-Simulated-Device-IP.
Les jetons sont gardés en mémoire : ils disparaissent au redémarrage.
"""
import base64
import binascii
import os
import secrets
import time
from urllib.parse import parse_qs, urlencode

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, RedirectResponse

from api.common import ApiError, fetch_one

PURPOSE = "dpv:FraudPreventionAndDetection"
CLIENT_ID = "bank-demo"
CLIENT_SECRET = os.environ.get("THIQA_CLIENT_SECRET", "demo-secret-local")
REDIRECT_URI = os.environ.get("THIQA_REDIRECT_URI", "http://localhost:8002/callback")

TWO_LEGGED = {"sim-swap", "sim-swap:check", "sim-swap:retrieve-date"}
THREE_LEGGED = {"number-verification:verify", "number-verification:device-phone-number:read"}
TOKEN_SECONDS = 300

tokens = {}
codes = {}
router = APIRouter()


def oauth_error(code, status=400):
    return JSONResponse({"error": code}, status_code=status)


def valid_scopes(scope, allowed):
    """La finalité est obligatoire, avec au moins une portée autorisée et aucune autre."""
    scopes = set(scope.split())
    actions = scopes - {"openid", PURPOSE}
    return PURPOSE in scopes and bool(actions) and actions <= allowed


@router.get("/authorize")
def authorize(client_id: str, redirect_uri: str, scope: str, state: str = "",
              response_type: str = "code",
              x_simulated_device_ip: str | None = Header(None)):
    # Ne jamais rediriger vers une adresse non enregistrée.
    if client_id != CLIENT_ID or redirect_uri != REDIRECT_URI:
        return oauth_error("invalid_request")

    def redirect(**params):
        return RedirectResponse(f"{redirect_uri}?{urlencode({**params, 'state': state})}", 302)

    if response_type != "code":
        return redirect(error="unsupported_response_type")
    if not valid_scopes(scope, THREE_LEGGED):
        return redirect(error="invalid_scope")
    row = fetch_one("SELECT msisdn FROM sessions WHERE ip_address = ? AND ended_at IS NULL",
                    (x_simulated_device_ip,))
    if row is None:
        return redirect(error="access_denied")
    code = secrets.token_urlsafe(24)
    codes[code] = {"msisdn": row[0], "scopes": set(scope.split()), "expires": time.time() + 60}
    return redirect(code=code)


def client_is_valid(authorization):
    try:
        kind, encoded = authorization.split(" ", 1)
        client_id, secret = base64.b64decode(encoded).decode().split(":", 1)
    except (AttributeError, ValueError, binascii.Error):
        return False
    return (kind.lower() == "basic" and client_id == CLIENT_ID
            and secrets.compare_digest(secret.encode(), CLIENT_SECRET.encode()))


@router.post("/token")
async def token(request: Request):
    if not client_is_valid(request.headers.get("authorization")):
        return oauth_error("invalid_client", 401)
    form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}

    if form.get("grant_type") == "client_credentials":
        if not valid_scopes(form.get("scope", ""), TWO_LEGGED):
            return oauth_error("invalid_scope")
        grant = {"msisdn": None, "scopes": set(form["scope"].split())}
    elif form.get("grant_type") == "authorization_code":
        grant = codes.pop(form.get("code"), None)
        if (grant is None or grant["expires"] < time.time()
                or form.get("redirect_uri") != REDIRECT_URI):
            return oauth_error("invalid_grant")
    else:
        return oauth_error("unsupported_grant_type")

    access_token = secrets.token_urlsafe(32)
    tokens[access_token] = {"msisdn": grant["msisdn"], "scopes": grant["scopes"],
                            "expires": time.time() + TOKEN_SECONDS}
    return {"access_token": access_token, "token_type": "Bearer", "expires_in": TOKEN_SECONDS,
            "scope": " ".join(sorted(grant["scopes"]))}


def require(*accepted, single_use=False):
    """Dépendance FastAPI : exige un jeton valide portant l'une des portées."""

    def dependency(authorization: str | None = Header(None)):
        kind, _, value = (authorization or "").partition(" ")
        grant = tokens.get(value) if kind.lower() == "bearer" else None
        if grant is None or grant["expires"] < time.time():
            raise ApiError(401, "UNAUTHENTICATED",
                           "Request not authenticated due to missing, invalid, or expired "
                           "credentials.")
        if not grant["scopes"] & set(accepted):
            raise ApiError(403, "PERMISSION_DENIED",
                           "Client does not have sufficient permissions to perform this action.")
        if single_use:
            tokens.pop(value, None)
        return grant

    return dependency
