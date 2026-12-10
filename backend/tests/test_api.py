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
    assert body["verdict"] == "Malicious" and 0 <= body["risk_score"] <= 100
    assert body["evidence"] and body["recommendations"]


def test_scan_message():
    r = client.post("/api/scan/message", json={"text": "Share your OTP to unblock your account immediately", "live": False})
    assert r.json()["verdict"] in ("Malicious", "Suspicious")


def test_validation_errors():
    assert client.post("/api/scan/url", json={"url": ""}).status_code == 422
    assert client.post("/api/scan/message", json={}).status_code == 422


def test_scan_qr_demo_image():
    with open(DEMO / "qr-refund-upi.png", "rb") as f:
        r = client.post("/api/scan/qr", files={"file": ("qr.png", f, "image/png")})
    body = r.json()
    assert body["qr_kind"] == "upi" and body["verdict"] == "Malicious"
    assert body["details"]["payee_vpa"] == "refund.desk7781@ybl"


def test_scan_qr_rejects_non_image():
    r = client.post("/api/scan/qr", files={"file": ("x.txt", b"not an image", "text/plain")})
    assert r.status_code == 400


def test_security_headers_present():
    r = client.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_cors_allows_frontend_but_not_random_sites():
    ok = client.options("/api/scan/url", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    bad = client.options("/api/scan/url", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in bad.headers


def test_oversized_request_rejected():
    r = client.post("/api/scan/qr", content=b"x", headers={"content-length": str(50 * 1024 * 1024), "content-type": "image/png"})
    assert r.status_code == 413


def test_health_reports_versions():
    v = client.get("/api/health").json()["versions"]
    assert v["scoring"] and v["api"]


def test_rate_limiter_window():
    from app.security import RateLimiter
    rl = RateLimiter(limit=3, window=60)
    assert [rl.hit("a", now=t) for t in (0, 1, 2)] == [0, 0, 0]
    assert rl.hit("a", now=3) > 0          # 4th inside the window is refused
    assert rl.hit("b", now=3) == 0         # other clients are unaffected
    assert rl.hit("a", now=61) == 0        # the window slides


def test_rate_limit_returns_429():
    from app.security import SecurityMiddleware
    from fastapi import FastAPI
    from app.security import RateLimiter
    mini = FastAPI()

    @mini.post("/api/scan/x")
    def x():
        return {"ok": True}
    mini.add_middleware(SecurityMiddleware, limiter=RateLimiter(limit=2))
    c = TestClient(mini)
    codes = [c.post("/api/scan/x").status_code for _ in range(3)]
    assert codes == [200, 200, 429]
