"""API CAMARA de THIQA sur le réseau simulé. Démonstration locale uniquement.

    uvicorn api.main:app --port 8001
"""
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError

from api import auth, number_verification, sim_swap
from api.common import ApiError, error_response

app = FastAPI(title="THIQA - API CAMARA", version="1.0.0")
app.include_router(auth.router)
app.include_router(sim_swap.router)
app.include_router(number_verification.router)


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
