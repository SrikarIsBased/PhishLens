"""API tests using FastAPI's TestClient (live lookups disabled)."""
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from app.main import app  # noqa: E402

client = TestClient(app)
DEMO = ROOT.parent / "frontend" / "public" / "demo"


def test_health():
    assert client.get("/api/health").json()["status"] == "ok"


def test_scan_url():
    r = client.post("/api/scan/url", json={"url": "http://sbi-kyc-update.online/login", "live": False})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "High Risk" and 0 <= body["risk_score"] <= 100
    assert body["evidence"] and body["recommendations"]


def test_scan_message():
    r = client.post("/api/scan/message", json={"text": "Share your OTP to unblock your account immediately", "live": False})
    assert r.json()["verdict"] in ("High Risk", "Suspicious")


def test_validation_errors():
    assert client.post("/api/scan/url", json={"url": ""}).status_code == 422
    assert client.post("/api/scan/message", json={}).status_code == 422


def test_scan_qr_demo_image():
    with open(DEMO / "qr-refund-upi.png", "rb") as f:
        r = client.post("/api/scan/qr", files={"file": ("qr.png", f, "image/png")})
    body = r.json()
    assert body["qr_kind"] == "upi" and body["verdict"] == "High Risk"
    assert body["details"]["payee_vpa"] == "refund.desk7781@ybl"


def test_scan_qr_rejects_non_image():
    r = client.post("/api/scan/qr", files={"file": ("x.txt", b"not an image", "text/plain")})
    assert r.status_code == 400
