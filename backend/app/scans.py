"""Recording scans and enforcing daily quotas."""
from __future__ import annotations

from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import GUEST_DAILY_SCANS, USER_DAILY_SCANS
from .db import Scan, User, iso, utcnow


def check_quota(db: Session, user: User | None, chash: str) -> None:
    since = utcnow() - timedelta(days=1)
    if user is not None:
        n = db.scalar(select(func.count()).select_from(Scan).where(Scan.user_id == user.id, Scan.created_at >= since))
        limit = USER_DAILY_SCANS
    else:
        n = db.scalar(select(func.count()).select_from(Scan).where(
            Scan.user_id.is_(None), Scan.client_hash == chash, Scan.created_at >= since))
        limit = GUEST_DAILY_SCANS
    if n >= limit:
        msg = "Daily scan limit reached." + ("" if user else " Sign in for a higher limit.")
        raise HTTPException(429, msg)


def record_scan(db: Session, result: dict, user: User | None, chash: str, input_text: str) -> str:
    keep = user is not None and user.history_opt_in
    v = result.get("versions", {})
    scan = Scan(user_id=user.id if user else None, client_hash=None if user else chash,
                kind=result["kind"], verdict=result["verdict"], risk_score=result["risk_score"],
                scoring_version=v.get("scoring", "?"), model_version=v.get("model"),
                input_text=input_text[:5000] if keep else None, result=None,
                ml_prob=(result.get("ml") or {}).get("phishing_probability"))
    db.add(scan)
    db.flush()
    result["scan_id"] = scan.id
    result["scanned_at"] = iso(scan.created_at)
    result["saved_to_history"] = keep
    if keep:
        scan.result = result
    db.commit()
    return scan.id


def scan_summary(s: Scan) -> dict:
    return {"scan_id": s.id, "kind": s.kind, "verdict": s.verdict, "risk_score": s.risk_score,
            "input": s.input_text, "scanned_at": iso(s.created_at),
            "versions": {"scoring": s.scoring_version, "model": s.model_version}}
