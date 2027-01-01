"""Fausse application bancaire : consomme l'API SIM Swap avant un virement.

    uvicorn bank.app:app --port 8002      (l'API SIM Swap doit tourner sur 8001)
"""
import os
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

# La politique appartient à la banque : l'API ne renvoie qu'un fait.
MAX_AGE_HOURS = 48

sim_swap_client = httpx.Client(
    base_url=os.environ.get("SIM_SWAP_URL", "http://127.0.0.1:8001"), timeout=3)

app = FastAPI(title="Banque de démonstration")


class Transfer(BaseModel):
    phoneNumber: str
    amount: float = Field(gt=0, allow_inf_nan=False)


@app.get("/")
def home():
    return FileResponse(Path(__file__).with_name("index.html"))


@app.post("/transfer")
def transfer(request: Transfer):
    try:
        response = sim_swap_client.post(
            "/sim-swap/v1/check",
            json={"phoneNumber": request.phoneNumber, "maxAge": MAX_AGE_HOURS})
        response.raise_for_status()
        swapped = response.json()["swapped"]
    except (httpx.HTTPError, KeyError, ValueError):
        # En cas de doute (API en panne, numéro inconnu), aucun virement.
        return {"approved": False, "message": "Vérification impossible : virement non effectué."}
    if swapped:
        return {"approved": False,
                "message": f"Virement refusé : la carte SIM a changé depuis moins de {MAX_AGE_HOURS} h."}
    return {"approved": True, "message": f"Virement de {request.amount:.3f} TND accepté."}
