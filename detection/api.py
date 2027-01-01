"""Run: uvicorn api:app --port 8000   (the operator / SMS firewall side calls this)."""
import joblib
from fastapi import FastAPI
from pydantic import BaseModel
from detector import correlate
from policy import decide

app = FastAPI(title="THIQA detection engine")
model = joblib.load("model.joblib")

class SMS(BaseModel):
    text: str
    foreign_sender: bool = False
    registered_sender: bool = False

class Event(BaseModel):
    t: float
    msisdn: str
    type: str

@app.post("/smishing/score")
def smishing(m: SMS):
    return decide(m.text, model, m.foreign_sender, m.registered_sender)   # text is never stored

@app.post("/correlate")
def corr(events: list[Event]):
    return correlate([e.model_dump() for e in events])
