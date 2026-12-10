"""ML model artefacts, calibration wrapper and drift monitoring."""
import json
import sys
from pathlib import Path

import numpy as np
from fastapi.testclient import TestClient

from app import drift
from app.db import Scan, SessionLocal
from app.main import app
from app.ml import model_metrics, url_phish_probability

ML = Path(__file__).resolve().parents[1] / "ml"
sys.path.insert(0, str(ML))
from ensemble import Calibrated  # noqa: E402


def test_metrics_are_versioned_and_complete():
    m = model_metrics()
    assert m["version"].startswith("url-hostname-")
    for k in ("roc_auc", "f1", "fpr", "fnr", "brier", "confusion_matrix", "operating_points", "drift_baseline"):
        assert k in m, k
    assert sum(m["drift_baseline"]["test_probability_histogram"]) == m["n_test"]
    cm = m["confusion_matrix"]
    assert cm["tn"] + cm["fp"] + cm["fn"] + cm["tp"] == m["n_test"]


def test_registry_lists_every_version():
    reg = json.loads((ML / "model_registry.json").read_text())
    assert [r["version"] for r in reg][:1] == ["url-hostname-v1"]
    assert reg[-1]["version"] == model_metrics()["version"]


def test_probabilities_are_valid():
    for u in ["https://github.com", "http://sbi-kyc-update-secure-login.xyz", "http://a1b2c3d4e5.top"]:
        p = url_phish_probability(u)
        assert 0.0 <= p <= 1.0


def test_calibrated_wrapper_is_monotonic():
    class Base:
        def predict_proba(self, X):
            x = np.asarray(X, dtype=float)
            return np.column_stack([1 - x, x])
    rng = np.random.default_rng(0)
    raw = rng.uniform(0, 1, 2000)
    y = (rng.uniform(0, 1, 2000) < raw ** 2).astype(int)   # base model is over-confident
    for method in ("sigmoid", "isotonic"):
        c = Calibrated(Base(), method).fit_from_scores(raw, y)
        out = c.predict_proba([0.1, 0.5, 0.9])[:, 1]
        assert np.all(np.diff(out) >= 0)
        assert out[1] < 0.5   # learned that a raw 0.5 is really ~0.25


def test_psi():
    assert drift.psi([10] * 10, [10] * 10) < 1e-9
    assert drift.psi([100, 0, 0, 0, 0, 0, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0, 0, 0, 0, 100]) > 0.25


def test_drift_endpoint_requires_admin_and_reports():
    c = TestClient(app)
    assert c.get("/api/admin/model/drift").status_code == 401
    c.post("/api/auth/register", json={"email": "drift-admin@example.com", "password": "correct horse battery"})
    assert c.get("/api/admin/model/drift").status_code == 403   # not in PHISHLENS_ADMIN_EMAILS
    c2 = TestClient(app)
    r = c2.post("/api/auth/register", json={"email": "admin@example.com", "password": "correct horse battery"})
    if r.status_code == 409:
        c2.post("/api/auth/login", json={"email": "admin@example.com", "password": "correct horse battery"})
    body = c2.get("/api/admin/model/drift").json()
    assert body["status"] in ("insufficient_data", "stable", "moderate_shift", "significant_shift")


def test_scan_records_ml_probability():
    r = TestClient(app).post("/api/scan/url", json={"url": "http://paytm-kyc-verify.top/x", "live": False}).json()
    with SessionLocal() as db:
        assert db.get(Scan, r["scan_id"]).ml_prob == r["ml"]["phishing_probability"]
