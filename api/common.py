"""Éléments partagés par les API : erreurs au format CAMARA et accès à la base simulée."""
import os
import sqlite3
from contextlib import closing

from fastapi.responses import JSONResponse

from simulator.generate import DEFAULT_DB


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


def error_response(status, code, message):
    return JSONResponse({"status": status, "code": code, "message": message}, status_code=status)


def fetch_one(query, params):
    path = os.environ.get("THIQA_DB", str(DEFAULT_DB))
    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as db:
        return db.execute(query, params).fetchone()
