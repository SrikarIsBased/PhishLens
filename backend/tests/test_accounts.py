"""Accounts, sessions, opt-in history, quotas and privacy guarantees."""
import uuid

import pytest
from fastapi.testclient import TestClient

from app.auth import hash_password, verify_password
from app.db import Scan, SessionLocal
from app.main import app

PW = "correct horse battery"


def new_client():
    return TestClient(app)


def register(c, email=None, pw=PW):
    email = email or f"u{uuid.uuid4().hex[:10]}@example.com"
    r = c.post("/api/auth/register", json={"email": email, "password": pw})
    return email, r


def test_password_hashing():
    h = hash_password("s3cret-password")
    assert h.startswith("scrypt$") and "s3cret" not in h
    assert verify_password("s3cret-password", h)
    assert not verify_password("wrong-password", h)
    assert hash_password("same") != hash_password("same")  # salted


def test_register_login_logout_flow():
    c = new_client()
    email, r = register(c)
    assert r.status_code == 201 and r.json()["email"] == email
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    assert c.get("/api/me").json()["email"] == email
    assert c.post("/api/auth/logout").status_code == 200
    assert c.get("/api/me").status_code == 401
    assert c.post("/api/auth/login", json={"email": email.upper(), "password": PW}).status_code == 200
    assert c.get("/api/me").status_code == 200


def test_bad_login_is_generic():
    c = new_client()
    email, _ = register(c)
    a = c.post("/api/auth/login", json={"email": email, "password": "wrong-password!"})
    b = c.post("/api/auth/login", json={"email": "nobody@example.com", "password": "wrong-password!"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()  # no account enumeration


@pytest.mark.parametrize("email,pw", [("not-an-email", PW), ("x@example.com", "short"), ("x@example.com", "aaaaaaaaaaaa")])
def test_register_validation(email, pw):
    assert register(new_client(), email, pw)[1].status_code == 422


def test_duplicate_email_rejected():
    c = new_client()
    email, _ = register(c)
    assert register(new_client(), email)[1].status_code == 409


def test_admin_role_from_env():
    _, r = register(new_client(), "admin@example.com")
    assert r.json()["role"] == "admin"


def test_guest_scans_store_no_input():
    c = new_client()
    r = c.post("/api/scan/url", json={"url": "http://guest-private-test.online/login", "live": False}).json()
    assert r["scan_id"] and r["saved_to_history"] is False
    with SessionLocal() as db:
        s = db.get(Scan, r["scan_id"])
        assert s.input_text is None and s.result is None and s.user_id is None
        assert s.client_hash and "testclient" not in s.client_hash  # IP is hashed


def test_history_is_opt_in():
    c = new_client()
    register(c)
    r = c.post("/api/scan/url", json={"url": "http://first.example.online", "live": False}).json()
    assert r["saved_to_history"] is False
    assert c.get("/api/me/history").json()["items"] == []
    assert c.patch("/api/me", json={"history_opt_in": True}).json()["history_opt_in"] is True
    r2 = c.post("/api/scan/message", json={"text": "Share your OTP now to avoid block", "live": False}).json()
    assert r2["saved_to_history"] is True
    items = c.get("/api/me/history").json()["items"]
    assert [i["scan_id"] for i in items] == [r2["scan_id"]]
    full = c.get(f"/api/scans/{r2['scan_id']}").json()
    assert full["verdict"] == r2["verdict"] and full["versions"]["scoring"]


def test_history_is_private_to_owner():
    a, b = new_client(), new_client()
    register(a)
    a.patch("/api/me", json={"history_opt_in": True})
    sid = a.post("/api/scan/url", json={"url": "http://owner-only.online", "live": False}).json()["scan_id"]
    register(b)
    assert b.get(f"/api/scans/{sid}").status_code == 404
    assert new_client().get(f"/api/scans/{sid}").status_code == 401


def test_clear_history_and_delete_account():
    c = new_client()
    email, _ = register(c)
    c.patch("/api/me", json={"history_opt_in": True})
    sid = c.post("/api/scan/url", json={"url": "http://to-delete.online", "live": False}).json()["scan_id"]
    assert c.delete("/api/me/history").status_code == 200
    with SessionLocal() as db:
        s = db.get(Scan, sid)
        assert s.input_text is None and s.result is None and s.user_id is None
    assert c.request("DELETE", "/api/me", json={"password": "wrong-password!"}).status_code == 401
    assert c.request("DELETE", "/api/me", json={"password": PW}).status_code == 200
    assert c.post("/api/auth/login", json={"email": email, "password": PW}).status_code == 401


def test_settings_validation():
    c = new_client()
    register(c)
    assert c.patch("/api/me", json={"language": "fr"}).status_code == 422
    assert c.patch("/api/me", json={"language": "te"}).json()["language"] == "te"


def test_guest_daily_quota(monkeypatch):
    from app import scans
    monkeypatch.setattr(scans, "GUEST_DAILY_SCANS", 2)
    c = TestClient(app, client=("203.0.113.77", 5000))
    codes = [c.post("/api/scan/url", json={"url": "http://quota.online", "live": False}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
