from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import intel
from .i18n import LANGS, catalog
from .auth import admin_user, client_hash, optional_user
from .drift import drift_report
from .config import CORS_ORIGIN_REGEX, CORS_ORIGINS, LIVE_CHECKS, MAX_UPLOAD_BYTES, SCORING_VERSION, VERDICTS
from .db import User, get_db, init_db
from .ml import model_metrics, model_version, _model
from .qr import decode_qr
from .routes_account import router as account_router
from .routes_admin import router as admin_router
from .rules import Evidence
from .scans import check_quota, record_scan
from .scoring import score_email, score_message, score_upi, score_url, _finish
from .security import SecurityMiddleware, client_key


@asynccontextmanager
async def lifespan(_app):
    logger = logging.getLogger("phishlens")
    if not logger.handlers:  # our own access log (no IPs, no query strings); run uvicorn with --no-access-log
        h = logging.StreamHandler()
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(h)
        logger.setLevel(logging.INFO)
    init_db()
    yield


app = FastAPI(title="PhishLens API", version="0.3.0", lifespan=lifespan,
              description="Explainable phishing / UPI-scam detection for URLs, messages and QR codes.")
app.add_middleware(SecurityMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_origin_regex=CORS_ORIGIN_REGEX,
                   allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Content-Type"])
app.include_router(account_router)
app.include_router(admin_router)


class UrlIn(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)
    live: bool = Field(True, description="Run live lookups (domain age, short-link expansion)")


class MessageIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)
    live: bool = True


class ScanContext:
    """Quota check before the scan, persistence after it."""

    def __init__(self, request: Request, user: User | None = Depends(optional_user), db: Session = Depends(get_db)):
        self.user, self.db = user, db
        self.chash = client_hash(client_key(request))
        check_quota(db, user, self.chash)

    def done(self, result: dict, input_text: str) -> dict:
        record_scan(self.db, result, self.user, self.chash, input_text)
        return result


@app.get("/api/health")
def health():
    return {"status": "ok", "ml_model_loaded": _model() is not None,
            "versions": {"api": app.version, "scoring": SCORING_VERSION, "model": model_version()},
            "verdicts": list(VERDICTS), "threat_intel": intel.status()}


@app.get("/api/i18n/{lang}")
def i18n_catalog(lang: str):
    """Translations for evidence titles, explanations (templates) and advice."""
    if lang not in LANGS:
        raise HTTPException(404, "Unsupported language")
    return catalog(lang)


@app.get("/api/model")
def model_info():
    return model_metrics() or {"loaded": False}


@app.get("/api/admin/model/drift")
def model_drift(days: int = 30, _admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    return drift_report(db, days=max(1, min(days, 365)))


@app.post("/api/scan/url")
def scan_url(body: UrlIn, ctx: ScanContext = Depends()):
    return ctx.done(score_url(body.url, live=body.live and LIVE_CHECKS), body.url)


@app.post("/api/scan/message")
def scan_message(body: MessageIn, ctx: ScanContext = Depends()):
    return ctx.done(score_message(body.text, live=body.live and LIVE_CHECKS), body.text)


def _read_capped(file: UploadFile, what: str) -> bytes:
    chunks, size = [], 0
    while chunk := file.file.read(256 * 1024):
        size += len(chunk)
        if size > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"{what} too large (max {MAX_UPLOAD_BYTES // (1024 * 1024)} MB).")
        chunks.append(chunk)
    return b"".join(chunks)


@app.post("/api/scan/email")
def scan_email(file: UploadFile = File(..., description=".eml file or the raw message source"),
               live: bool = Form(True), ctx: ScanContext = Depends()):
    raw = _read_capped(file, "Email")
    try:
        res = score_email(raw, live=live and LIVE_CHECKS)
    except ValueError as e:
        raise HTTPException(400, str(e))
    summary = f"{res['details']['from']['address']} | {res['details']['subject']}"
    return ctx.done(res, summary)


@app.post("/api/scan/qr")
def scan_qr(file: UploadFile = File(...), ctx: ScanContext = Depends()):
    try:
        texts = decode_qr(_read_capped(file, "Image"))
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
        res = score_url(payload, live=LIVE_CHECKS)
    else:
        res = score_message(payload, live=LIVE_CHECKS)
    res["decoded"] = payload
    res["qr_kind"] = res["kind"]
    res["kind"] = "qr"
    return ctx.done(res, payload)
