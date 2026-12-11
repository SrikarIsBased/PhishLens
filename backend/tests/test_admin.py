"""Admin dashboard API: admin-only, aggregates metadata, never exposes scanned content."""
from fastapi.testclient import TestClient

from app.main import app
from tests.test_accounts import PW, register

SECRET = "http://admin-privacy-check-7731.online/login"


def admin_client():
    c = TestClient(app)
    _, r = register(c, "admin@example.com")
    if r.status_code != 201:  # already registered by another test
        assert c.post("/api/auth/login", json={"email": "admin@example.com", "password": PW}).status_code == 200
    return c


def test_admin_endpoints_need_admin():
    assert TestClient(app).get("/api/admin/overview").status_code == 401
    c = TestClient(app)
    register(c)
    assert c.get("/api/admin/overview").status_code == 403
    assert c.get("/api/admin/scans").status_code == 403


def test_overview_counts_and_privacy():
    guest = TestClient(app)
    guest.post("/api/scan/url", json={"url": SECRET, "live": False})
    user = TestClient(app)
    register(user)
    user.patch("/api/me", json={"history_opt_in": True})
    user.post("/api/scan/message", json={"text": f"Your KYC expires, share OTP at {SECRET}", "live": False})

    c = admin_client()
    o = c.get("/api/admin/overview?days=7")
    assert o.status_code == 200
    body = o.json()
    s = body["scans"]
    assert s["total"] >= 2 and s["from_accounts"] >= 1 and s["from_guests"] >= 1
    assert set(s["by_verdict"]) == {"Malicious", "Suspicious", "Safe", "Unknown"}
    assert len(s["daily"]) == 7 and sum(sum(v for k, v in d.items() if k != "date") for d in s["daily"]) == s["total"]
    assert body["users"]["admins"] >= 1 and "drift" in body and body["threat_intel"]
    recent = c.get("/api/admin/scans?limit=20")
    assert recent.status_code == 200 and recent.json()["items"]
    for text in (o.text, recent.text):  # nothing scanned, no hashes, no emails
        assert "admin-privacy-check" not in text and "client_hash" not in text and "@example.com" not in text


def test_overview_window_validation():
    c = admin_client()
    assert c.get("/api/admin/overview?days=0").status_code == 422
    assert c.get("/api/admin/overview?days=400").status_code == 422
