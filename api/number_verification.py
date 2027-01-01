"""CAMARA Number Verification v2 (définition 2.1.1, publication r4.2).

Répond sur la session en cours : après un SIM swap réussi, le fraudeur obtient `true`.
"""
import hashlib

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, model_validator

from api.auth import require
from api.sim_swap import PHONE_PATTERN

router = APIRouter(prefix="/number-verification/v2")


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    phoneNumber: str | None = Field(None, pattern=PHONE_PATTERN, max_length=16)
    hashedPhoneNumber: str | None = Field(None, pattern=r"^[a-fA-F0-9]{64}$")

    @model_validator(mode="after")
    def exactly_one(self):
        if len(self.model_fields_set) != 1 or (self.phoneNumber or self.hashedPhoneNumber) is None:
            raise ValueError("exactement un des deux champs est requis")
        return self


@router.post("/verify")
def verify(body: VerifyRequest,
           grant=Depends(require("number-verification:verify", single_use=True))):
    if body.phoneNumber is not None:
        verified = body.phoneNumber == grant["msisdn"]
    else:
        expected = hashlib.sha256(grant["msisdn"].encode()).hexdigest()
        verified = body.hashedPhoneNumber.lower() == expected
    return {"devicePhoneNumberVerified": verified}


@router.get("/device-phone-number")
def device_phone_number(grant=Depends(require(
        "number-verification:device-phone-number:read", single_use=True))):
    return {"devicePhoneNumber": grant["msisdn"]}
