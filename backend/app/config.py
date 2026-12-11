"""Runtime settings (from environment variables) and the versioned scoring policy.

Secrets and deployment-specific values come only from the environment, never from code.
"""
from __future__ import annotations

import os

# --- scoring policy -------------------------------------------------------
# Bump SCORING_VERSION whenever thresholds, weights or verdict rules change, so every
# stored scan and PDF report says which policy produced it.
SCORING_VERSION = "2.0.0"
MALICIOUS_AT = 60      # score >= this -> Malicious
SUSPICIOUS_AT = 30     # score >= this -> Suspicious
# Below SUSPICIOUS_AT the verdict is Safe ONLY with positive evidence (official domain,
# well-established popular site, long-registered domain). Otherwise it is Unknown:
# "no warning signs found" is never treated as "safe".
VERDICTS = ("Safe", "Suspicious", "Malicious", "Unknown")


def _list(name: str, default: str) -> list[str]:
    return [x.strip() for x in os.getenv(name, default).split(",") if x.strip()]


# --- HTTP / security --------------------------------------------------------
CORS_ORIGINS = _list("PHISHLENS_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
# Chrome extensions call the API from chrome-extension://<id>; allow them by pattern.
CORS_ORIGIN_REGEX = os.getenv("PHISHLENS_CORS_ORIGIN_REGEX", r"^chrome-extension://[a-p]{32}$")
RATE_LIMIT_PER_MIN = int(os.getenv("PHISHLENS_RATE_LIMIT_PER_MIN", "30"))
AUTH_RATE_LIMIT_PER_MIN = int(os.getenv("PHISHLENS_AUTH_RATE_LIMIT_PER_MIN", "20"))  # sign-up/sign-in/sign-out per client
LIVE_CHECKS = os.getenv("PHISHLENS_LIVE_CHECKS", "1") == "1"  # 0 = never contact outside services (CI, offline demos)
TRUST_PROXY = os.getenv("PHISHLENS_TRUST_PROXY", "0") == "1"  # use X-Forwarded-For only behind our own proxy
MAX_UPLOAD_BYTES = int(os.getenv("PHISHLENS_MAX_UPLOAD_BYTES", str(8 * 1024 * 1024)))
MAX_IMAGE_PIXELS = int(os.getenv("PHISHLENS_MAX_IMAGE_PIXELS", str(25_000_000)))

# --- data & accounts -------------------------------------------------------------
_DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
DATABASE_URL = os.getenv("PHISHLENS_DATABASE_URL", "sqlite:///" + os.path.join(_DATA_DIR, "phishlens.db").replace("\\", "/"))
# Used to keyed-hash client IPs (guest quotas) so raw IPs are never stored. If unset (local dev)
# a random key is generated per process: quotas then reset on restart, which is fine for dev.
SECRET_KEY = os.getenv("PHISHLENS_SECRET_KEY") or None
SESSION_DAYS = int(os.getenv("PHISHLENS_SESSION_DAYS", "14"))
COOKIE_SECURE = os.getenv("PHISHLENS_COOKIE_SECURE", "0") == "1"   # set 1 when served over HTTPS
ADMIN_EMAILS = {e.lower() for e in _list("PHISHLENS_ADMIN_EMAILS", "")}
GUEST_DAILY_SCANS = int(os.getenv("PHISHLENS_GUEST_DAILY_SCANS", "50"))
USER_DAILY_SCANS = int(os.getenv("PHISHLENS_USER_DAILY_SCANS", "500"))
LOGIN_ATTEMPTS_PER_15MIN = int(os.getenv("PHISHLENS_LOGIN_ATTEMPTS_PER_15MIN", "10"))
