"""Model drift monitoring: compare live ML scores with the test-set distribution saved at training.

Population Stability Index (PSI) over 10 probability bins. Rule of thumb:
  < 0.10 stable, 0.10-0.25 moderate shift, > 0.25 significant shift (investigate / retrain).
Production traffic is naturally different from a 39%-phishing test set, so a moderate PSI is
expected; the useful signal is the trend over time.
"""
from __future__ import annotations

from datetime import timedelta

import numpy as np
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import Scan, utcnow
from .ml import model_metrics, model_version

MIN_SAMPLES = 100


def psi(expected: list[int], actual: list[int]) -> float:
    e = np.asarray(expected, dtype=float)
    a = np.asarray(actual, dtype=float)
    e = np.clip(e / max(e.sum(), 1), 1e-4, None)
    a = np.clip(a / max(a.sum(), 1), 1e-4, None)
    return float(np.sum((a - e) * np.log(a / e)))


def drift_report(db: Session, days: int = 30, limit: int = 5000) -> dict:
    m = model_metrics() or {}
    base = (m.get("drift_baseline") or {}).get("test_probability_histogram")
    version = model_version()
    since = utcnow() - timedelta(days=days)
    probs = db.scalars(select(Scan.ml_prob).where(Scan.ml_prob.is_not(None), Scan.created_at >= since,
                                                  Scan.model_version == version)
                       .order_by(Scan.created_at.desc()).limit(limit)).all()
    live_hist = np.histogram(np.clip(probs, 0, 1), bins=10, range=(0, 1))[0].astype(int).tolist() if probs else [0] * 10
    out = {"model_version": version, "window_days": days, "n_live": len(probs),
           "baseline_histogram": base, "live_histogram": live_hist, "psi": None, "status": "insufficient_data"}
    if base is None:
        out["status"] = "no_baseline"
    elif len(probs) >= MIN_SAMPLES:
        v = psi(base, live_hist)
        out["psi"] = round(v, 4)
        out["status"] = "stable" if v < 0.10 else "moderate_shift" if v < 0.25 else "significant_shift"
    return out
