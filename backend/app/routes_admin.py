"""Admin dashboard API. Aggregates only metadata (kind, verdict, score, versions, time):
never the scanned text, results, client hashes or which user ran a scan."""
from collections import Counter, defaultdict
from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import intel
from .auth import admin_user
from .config import SCORING_VERSION, VERDICTS
from .db import Scan, User, aware, get_db, iso, utcnow
from .drift import drift_report
from .ml import model_version

router = APIRouter(prefix="/api/admin", tags=["admin"])
MAX_ROWS = 200_000


@router.get("/overview")
def overview(days: int = Query(30, ge=1, le=365), _admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    now = utcnow()
    since = now - timedelta(days=days)
    rows = db.execute(
        select(Scan.created_at, Scan.kind, Scan.verdict, Scan.risk_score, Scan.scoring_version,
               Scan.model_version, Scan.user_id.is_not(None))
        .where(Scan.created_at >= since).order_by(Scan.created_at.desc()).limit(MAX_ROWS)
    ).all()

    by_verdict, by_kind = Counter(), Counter()
    scoring, models = Counter(), Counter()
    daily: dict[str, Counter] = defaultdict(Counter)
    account = 0
    score_sum = 0
    for created, kind, verdict, score, sv, mv, is_account in rows:
        by_verdict[verdict] += 1
        by_kind["qr" if kind == "upi" else kind] += 1
        scoring[sv] += 1
        if mv:
            models[mv] += 1
        daily[aware(created).date().isoformat()][verdict] += 1
        account += bool(is_account)
        score_sum += score
    days_list = [(since + timedelta(days=i + 1)).date().isoformat() for i in range(days)]
    n = len(rows)
    users_total = db.scalar(select(func.count()).select_from(User)) or 0
    return {
        "window_days": days,
        "generated_at": iso(now),
        "truncated": n >= MAX_ROWS,
        "scans": {
            "total": n,
            "by_verdict": {v: by_verdict.get(v, 0) for v in VERDICTS},
            "by_kind": dict(by_kind.most_common()),
            "from_accounts": account,
            "from_guests": n - account,
            "average_risk": round(score_sum / n, 1) if n else None,
            "daily": [{"date": d, **{v: daily[d].get(v, 0) for v in VERDICTS}} for d in days_list],
            "scoring_versions": dict(scoring.most_common()),
            "model_versions": dict(models.most_common()),
        },
        "users": {
            "total": users_total,
            "new_in_window": db.scalar(select(func.count()).select_from(User).where(User.created_at >= since)) or 0,
            "history_opt_in": db.scalar(select(func.count()).select_from(User).where(User.history_opt_in.is_(True))) or 0,
            "admins": db.scalar(select(func.count()).select_from(User).where(User.role == "admin")) or 0,
            "languages": dict(db.execute(select(User.language, func.count()).group_by(User.language)).all()),
        },
        "versions": {"scoring": SCORING_VERSION, "model": model_version()},
        "threat_intel": intel.status(),
        "drift": drift_report(db, days=days),
    }


@router.get("/scans")
def recent_scans(limit: int = Query(50, ge=1, le=200), _admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    rows = db.execute(select(Scan).order_by(Scan.created_at.desc()).limit(limit)).scalars().all()
    return {"items": [{
        "scan_id": s.id, "kind": s.kind, "verdict": s.verdict, "risk_score": s.risk_score,
        "scoring_version": s.scoring_version, "model_version": s.model_version,
        "source": "account" if s.user_id else "guest", "scanned_at": iso(s.created_at),
    } for s in rows]}
