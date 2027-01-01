"""API CAMARA SIM Swap v1 (définition 1.0.0, publication r1.4) sur le réseau simulé.

    uvicorn api.main:app --port 8001

Pas encore d'authentification OAuth 2.0 : à n'utiliser qu'en local.
"""
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StrictInt

from simulator.generate import DEFAULT_DB

PHONE_PATTERN = r"^\+[1-9][0-9]{4,14}$"


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


class PhoneRequest(BaseModel):
    phoneNumber: str | None = Field(None, pattern=PHONE_PATTERN, max_length=16)


class CheckRequest(PhoneRequest):
    maxAge: StrictInt = Field(240, ge=1, le=2400)


def latest_sim_change(phone_number):
    """Date de la dernière activation de SIM (la première activation compte aussi)."""
    # Sans jeton à 3 acteurs, le numéro doit venir du corps de la requête.
    if phone_number is None:
        raise ApiError(422, "UNIDENTIFIABLE_PHONE_NUMBER", "The phone number cannot be identified")
    path = os.environ.get("THIQA_DB", str(DEFAULT_DB))
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        row = db.execute("SELECT MAX(activated_at) FROM sim_history WHERE msisdn = ?",
                         (phone_number,)).fetchone()
    if row[0] is None:
        raise ApiError(404, "NOT_FOUND", "The specified resource is not found.")
    return datetime.fromisoformat(row[0].replace("Z", "+00:00"))


router = APIRouter(prefix="/sim-swap/v1")


@router.post("/check")
def check(body: CheckRequest):
    age = datetime.now(timezone.utc) - latest_sim_change(body.phoneNumber)
    return {"swapped": age <= timedelta(hours=body.maxAge)}


@router.post("/retrieve-date")
def retrieve_date(body: PhoneRequest):
    changed = latest_sim_change(body.phoneNumber)
    return {"latestSimChange": changed.strftime("%Y-%m-%dT%H:%M:%SZ")}


app = FastAPI(title="THIQA - CAMARA SIM Swap", version="1.0.0")
app.include_router(router)


def error_response(status, code, message):
    return JSONResponse({"status": status, "code": code, "message": message}, status_code=status)


@app.exception_handler(ApiError)
def handle_api_error(request: Request, error: ApiError):
    return error_response(error.status, error.code, error.message)


# FastAPI répond 422 par défaut ; CAMARA exige 400 INVALID_ARGUMENT.
@app.exception_handler(RequestValidationError)
def handle_invalid_request(request: Request, error: RequestValidationError):
    return error_response(400, "INVALID_ARGUMENT",
                          "Client specified an invalid argument, request body or query param.")


@app.middleware("http")
async def echo_correlator(request: Request, call_next):
    response = await call_next(request)
    correlator = request.headers.get("x-correlator")
    if correlator:
        response.headers["x-correlator"] = correlator
    return response
