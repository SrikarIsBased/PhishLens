"""HTTP hardening: origin checks, per-client rate limiting, security headers and a privacy-safe access log.

The limiter is in-memory (one process). With several workers or hosts it should move to
Redis; that is planned with the Docker phase.
"""
from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from collections import deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from .config import (AUTH_RATE_LIMIT_PER_MIN, COOKIE_SECURE, CORS_ORIGIN_REGEX, CORS_ORIGINS, MAX_UPLOAD_BYTES,
                     RATE_LIMIT_PER_MIN, TRUST_PROXY)

log = logging.getLogger("phishlens.access")
_ORIGIN_RE = re.compile(CORS_ORIGIN_REGEX) if CORS_ORIGIN_REGEX else None
_UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    # the API only returns JSON; nothing should ever be rendered or framed from it
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


class RateLimiter:
    """Sliding window: at most `limit` requests per `window` seconds per key."""

    def __init__(self, limit: int, window: float = 60.0, max_keys: int = 50_000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, now: float | None = None) -> float:
        """Record a request. Returns 0 if allowed, else seconds until the next slot."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                if len(self._hits) >= self.max_keys:
                    self._hits.clear()  # crude memory bound; keeps the service up under key floods
                q = self._hits[key] = deque()
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= self.limit:
                return self.window - (now - q[0])
            q.append(now)
            return 0.0


def client_key(request: Request) -> str:
    if TRUST_PROXY:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def origin_allowed(request: Request) -> bool:
    """Cross-site request check for state-changing requests (defence in depth on top of SameSite cookies).
    Requests without an Origin header (curl, server-to-server) are allowed: they carry no browser cookies
    by accident. A browser always sends Origin on cross-site POST/PATCH/DELETE."""
    origin = request.headers.get("origin")
    if not origin:
        return True
    if origin in CORS_ORIGINS or (_ORIGIN_RE and _ORIGIN_RE.fullmatch(origin)):
        return True
    host = request.headers.get("x-forwarded-host") if TRUST_PROXY else None
    host = host or request.headers.get("host", "")
    return origin.split("://", 1)[-1] == host  # same origin (e.g. behind the Docker web server)


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, limiter: RateLimiter | None = None, auth_limiter: RateLimiter | None = None):
        super().__init__(app)
        self.limiter = limiter or RateLimiter(RATE_LIMIT_PER_MIN)
        self.auth_limiter = auth_limiter or RateLimiter(AUTH_RATE_LIMIT_PER_MIN)

    async def dispatch(self, request: Request, call_next):
        rid = uuid.uuid4().hex[:16]
        start = time.perf_counter()
        response = await self._handle(request, call_next)
        response.headers["X-Request-ID"] = rid
        # Never log query strings, bodies, cookies or client IPs: they can hold what people scanned.
        log.info("%s %s %s %.0fms rid=%s", request.method, request.url.path, response.status_code,
                 (time.perf_counter() - start) * 1000, rid)
        return response

    async def _handle(self, request: Request, call_next):
        if request.method in _UNSAFE and not origin_allowed(request):
            return self._secure(JSONResponse({"detail": "Cross-site request blocked."}, status_code=403), request)
        if request.method == "POST" and request.url.path.startswith("/api/auth/"):
            wait = self.auth_limiter.hit(client_key(request))
            if wait:
                return self._secure(JSONResponse({"detail": "Too many attempts. Please wait a moment."},
                                                 status_code=429, headers={"Retry-After": str(int(wait) + 1)}), request)
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > MAX_UPLOAD_BYTES + 64 * 1024):
            return self._secure(JSONResponse({"detail": "Request too large."}, status_code=413), request)
        if request.method == "POST" and request.url.path.startswith("/api/scan"):
            wait = self.limiter.hit(client_key(request))
            if wait:
                return self._secure(JSONResponse(
                    {"detail": "Too many scans. Please wait a moment and try again."},
                    status_code=429, headers={"Retry-After": str(int(wait) + 1)}), request)
        response = await call_next(request)
        return self._secure(response, request)

    @staticmethod
    def _secure(response, request: Request):
        for k, v in SECURITY_HEADERS.items():
            if k == "Content-Security-Policy" and request.url.path.startswith(_DOCS_PATHS):
                continue  # Swagger UI needs its scripts
            response.headers.setdefault(k, v)
        if COOKIE_SECURE:  # served over HTTPS
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response
