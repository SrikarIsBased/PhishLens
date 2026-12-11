"""Phase 8 hardening: cross-site request blocking, auth rate limit, request ids, HSTS, log privacy."""
import logging

from fastapi.testclient import TestClient
from starlette.requests import Request

from app import security
from app.main import app

client = TestClient(app)


def _req(headers):
    scope = {"type": "http", "method": "POST", "path": "/api/me", "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
    return Request(scope)


def test_origin_rules():
    assert security.origin_allowed(_req({}))  # non-browser clients
    assert security.origin_allowed(_req({"origin": "http://localhost:5173"}))
    assert security.origin_allowed(_req({"origin": "chrome-extension://" + "a" * 32}))
    assert security.origin_allowed(_req({"origin": "https://phishlens.example", "host": "phishlens.example"}))  # same origin
    assert not security.origin_allowed(_req({"origin": "https://evil.example", "host": "phishlens.example"}))
    assert not security.origin_allowed(_req({"origin": "null", "host": "phishlens.example"}))


def test_cross_site_writes_are_blocked_but_reads_are_not():
    evil = {"Origin": "https://evil.example"}
    assert client.post("/api/auth/logout", json={}, headers=evil).status_code == 403
    r = client.post("/api/scan/url", json={"url": "https://example.com", "live": False}, headers=evil)
    assert r.status_code == 403 and r.headers["X-Content-Type-Options"] == "nosniff"
    assert client.get("/api/health", headers=evil).status_code == 200
    ok = client.post("/api/scan/url", json={"url": "https://example.com", "live": False}, headers={"Origin": "http://localhost:5173"})
    assert ok.status_code == 200


def test_auth_rate_limit():
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    mini = Starlette(routes=[Route("/api/auth/login", lambda r: PlainTextResponse("ok"), methods=["POST"])])
    mini.add_middleware(security.SecurityMiddleware, auth_limiter=security.RateLimiter(3))
    c = TestClient(mini)
    codes = [c.post("/api/auth/login").status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_request_id_and_private_access_log(caplog):
    with caplog.at_level(logging.INFO, logger="phishlens.access"):
        r = client.post("/api/scan/url", json={"url": "http://secret-log-check.online/?otp=123456", "live": False})
    rid = r.headers["X-Request-ID"]
    assert len(rid) == 16
    line = next(rec.getMessage() for rec in caplog.records if rid in rec.getMessage())
    assert line.startswith("POST /api/scan/url 200")
    assert "secret-log-check" not in caplog.text and "123456" not in caplog.text and "testclient" not in caplog.text


def test_hsts_only_over_https(monkeypatch):
    assert "Strict-Transport-Security" not in client.get("/api/health").headers
    monkeypatch.setattr(security, "COOKIE_SECURE", True)
    assert client.get("/api/health").headers["Strict-Transport-Security"].startswith("max-age=")
