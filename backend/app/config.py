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
TRUST_PROXY = os.getenv("PHISHLENS_TRUST_PROXY", "0") == "1"  # use X-Forwarded-For only behind our own proxy
MAX_UPLOAD_BYTES = int(os.getenv("PHISHLENS_MAX_UPLOAD_BYTES", str(8 * 1024 * 1024)))
MAX_IMAGE_PIXELS = int(os.getenv("PHISHLENS_MAX_IMAGE_PIXELS", str(25_000_000)))
