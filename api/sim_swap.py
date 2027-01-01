"""CAMARA SIM Swap v1 (définition 1.0.0, publication r1.4)."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, StrictInt

from api.auth import require
from api.common import ApiError, fetch_one

PHONE_PATTERN = r"^\+[1-9][0-9]{4,14}$"

router = APIRouter(prefix="/sim-swap/v1")


class PhoneRequest(BaseModel):
    phoneNumber: str | None = Field(None, pattern=PHONE_PATTERN, max_length=16)


class CheckRequest(PhoneRequest):
    maxAge: StrictInt = Field(240, ge=1, le=2400)


def latest_sim_change(phone_number):
    """Date de la dernière activation de SIM (la première activation compte aussi)."""
    # Sans jeton à 3 acteurs, le numéro doit venir du corps de la requête.
    if phone_number is None:
        raise ApiError(422, "UNIDENTIFIABLE_PHONE_NUMBER", "The phone number cannot be identified")
    latest = fetch_one("SELECT MAX(activated_at) FROM sim_history WHERE msisdn = ?",
                       (phone_number,))[0]
    if latest is None:
        raise ApiError(404, "NOT_FOUND", "The specified resource is not found.")
    return datetime.fromisoformat(latest.replace("Z", "+00:00"))


@router.post("/check", dependencies=[Depends(require("sim-swap:check", "sim-swap"))])
def check(body: CheckRequest):
    age = datetime.now(timezone.utc) - latest_sim_change(body.phoneNumber)
    return {"swapped": age <= timedelta(hours=body.maxAge)}


@router.post("/retrieve-date",
             dependencies=[Depends(require("sim-swap:retrieve-date", "sim-swap"))])
def retrieve_date(body: PhoneRequest):
    changed = latest_sim_change(body.phoneNumber)
    return {"latestSimChange": changed.strftime("%Y-%m-%dT%H:%M:%SZ")}
