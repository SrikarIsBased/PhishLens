from __future__ import annotations

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .ml import model_metrics, _model
from .qr import decode_qr
from .scoring import score_message, score_upi, score_url, _finish, clamp
from .rules import Evidence

app = FastAPI(title="PhishLens API", version="0.1.0",
              description="Explainable phishing / UPI-scam detection for URLs, messages and QR codes.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


class UrlIn(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    live: bool = Field(True, description="Run live lookups (domain age, short-link expansion)")


class MessageIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)
    live: bool = True


@app.get("/api/health")
def health():
    return {"status": "ok", "ml_model_loaded": _model() is not None}


@app.get("/api/model")
def model_info():
    return model_metrics() or {"loaded": False}


@app.post("/api/scan/url")
def scan_url(body: UrlIn):
    return score_url(body.url, live=body.live)


@app.post("/api/scan/message")
def scan_message(body: MessageIn):
    return score_message(body.text, live=body.live)


@app.post("/api/scan/qr")
async def scan_qr(file: UploadFile = File(...)):
    data = await file.read()
    if len(data) > 8 * 1024 * 1024:
        raise HTTPException(413, "Image too large (max 8 MB).")
    try:
        texts = decode_qr(data)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if not texts:
        return _finish("qr", "", [Evidence("No QR code found", "Try a sharper, well-lit, straight-on photo.", 0)],
                       0, {"decoded": None, "ml": None}, inconclusive=True)
    payload = texts[0]
    low = payload.lower()
    if low.startswith("upi://"):
        res = score_upi(payload)
    elif low.startswith(("http://", "https://", "www.")) or ("." in payload and " " not in payload):
        res = score_url(payload, live=True)
    else:
        res = score_message(payload, live=True)
    res["decoded"] = payload
    res["qr_kind"] = res["kind"]
    res["kind"] = "qr"
    return res
