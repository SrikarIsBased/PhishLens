"""Loads the trained URL model (if present) and scores URLs."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ML_DIR = Path(__file__).resolve().parent.parent / "ml"
sys.path.insert(0, str(ML_DIR))

_cache: dict = {}


def _model():
    """Load once; if the model isn't trained yet, keep checking on later calls."""
    if "model" not in _cache:
        path = ML_DIR / "url_model.joblib"
        if not path.exists():
            return None
        import joblib
        _cache["model"] = joblib.load(path)
    return _cache["model"]


def model_metrics() -> dict | None:
    p = ML_DIR / "metrics.json"
    return json.loads(p.read_text()) if p.exists() else None


def model_version() -> str | None:
    """Version string of the loaded URL model (None when no model is trained)."""
    if "version" not in _cache:
        m = model_metrics()
        _cache["version"] = (m.get("version") or "url-hostname-v1") if m else None
    return _cache["version"]


def url_phish_probability(url: str) -> float | None:
    model = _model()
    if model is None:
        return None
    from train import clean_url  # same preprocessing as training
    return float(model.predict_proba([clean_url(url)])[0, 1])
