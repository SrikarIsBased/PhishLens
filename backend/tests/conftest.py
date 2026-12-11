"""Test setup: a throwaway SQLite database and relaxed limits (limits have their own unit tests)."""
import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="phishlens-test-")
os.environ["PHISHLENS_DATABASE_URL"] = "sqlite:///" + os.path.join(_tmp, "test.db").replace("\\", "/")
os.environ.setdefault("PHISHLENS_RATE_LIMIT_PER_MIN", "10000")
os.environ.setdefault("PHISHLENS_AUTH_RATE_LIMIT_PER_MIN", "10000")
os.environ.setdefault("PHISHLENS_GUEST_DAILY_SCANS", "10000")
os.environ.setdefault("PHISHLENS_LOGIN_ATTEMPTS_PER_15MIN", "10000")
os.environ.setdefault("PHISHLENS_ADMIN_EMAILS", "admin@example.com")
os.environ["PHISHLENS_OPENPHISH"] = "0"  # no feed download during tests
for k in ("SAFE_BROWSING", "URLHAUS", "PHISHTANK", "VIRUSTOTAL"):
    os.environ.pop(f"PHISHLENS_{k}_KEY", None)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.db import init_db  # noqa: E402

init_db()
