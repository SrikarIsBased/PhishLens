"""HTTP hardening: per-client rate limiting and security headers.

The limiter is in-memory (one process). With several workers or hosts it should move to
Redis; that is planned with the Docker phase.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from .config import MAX_UPLOAD_BYTES, RATE_LIMIT_PER_MIN, TRUST_PROXY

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


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, limiter: RateLimiter | None = None):
        super().__init__(app)
        self.limiter = limiter or RateLimiter(RATE_LIMIT_PER_MIN)

    async def dispatch(self, request: Request, call_next):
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
        return response
