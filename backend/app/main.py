from __future__ import annotations

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .config import CORS_ORIGIN_REGEX, CORS_ORIGINS, MAX_UPLOAD_BYTES, SCORING_VERSION, VERDICTS
from .ml import model_metrics, model_version, _model
from .qr import decode_qr
from .rules import Evidence
from .scoring import score_message, score_upi, score_url, _finish
from .security import SecurityMiddleware

app = FastAPI(title="PhishLens API", version="0.2.0",
              description="Explainable phishing / UPI-scam detection for URLs, messages and QR codes.")
app.add_middleware(SecurityMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_origin_regex=CORS_ORIGIN_REGEX,
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


class UrlIn(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    live: bool = Field(True, description="Run live lookups (domain age, short-link expansion)")


class MessageIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)
    live: bool = True


@app.get("/api/health")
def health():
    return {"status": "ok", "ml_model_loaded": _model() is not None,
            "versions": {"api": app.version, "scoring": SCORING_VERSION, "model": model_version()},
            "verdicts": list(VERDICTS)}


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
    chunks, size = [], 0
    while chunk := await file.read(256 * 1024):
        size += len(chunk)
        if size > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"Image too large (max {MAX_UPLOAD_BYTES // (1024 * 1024)} MB).")
        chunks.append(chunk)
    data = b"".join(chunks)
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
