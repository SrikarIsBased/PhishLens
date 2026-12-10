"""Optional live lookups: domain registration age (RDAP) and short-link expansion.

Both are best-effort with short timeouts and an in-memory cache. If the network is
down, scans still work using the offline rules and model.

Safety: short links are expanded through app.safe_fetch (HEAD only, public IPs only,
every redirect re-validated). RDAP queries go only to rdap.org with a validated domain.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .safe_fetch import ExpandResult, expand

TIMEOUT = 4
UA = "PhishLens/0.2 (+https://github.com/SrikarIsBased/PhishLens)"
_age_cache: dict[str, tuple[float, dict]] = {}
_expand_cache: dict[str, tuple[float, ExpandResult]] = {}
TTL = 3600
MAX_CACHE = 5000
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def _remember(cache: dict, key: str, value) -> None:
    if len(cache) >= MAX_CACHE:
        cache.pop(next(iter(cache)))
    cache[key] = (time.time(), value)


def domain_age(domain: str) -> dict:
    """Return {"status": "ok"|"not_found"|"unavailable", "created": iso, "age_days": int}."""
    domain = domain.lower()
    if not _DOMAIN_RE.match(domain):
        return {"status": "unavailable"}
    now = time.time()
    if domain in _age_cache and now - _age_cache[domain][0] < TTL:
        return _age_cache[domain][1]
    result: dict = {"status": "unavailable"}
    try:
        req = urllib.request.Request(f"https://rdap.org/domain/{domain}", headers={"User-Agent": UA, "Accept": "application/rdap+json"})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            data = json.loads(r.read(500_000))
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                result = {"status": "ok", "created": created.date().isoformat(),
                          "age_days": (datetime.now(timezone.utc) - created).days}
                break
        else:
            result = {"status": "ok_no_date"}
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read(2000).decode("utf-8", "ignore")
        except Exception:
            pass
        # rdap.org answers 404 both for "no such domain" and "this TLD has no RDAP server"
        no_service = "No RDAP service" in body
        result = {"status": "not_found" if e.code == 404 and not no_service else "unavailable"}
    except Exception:  # network errors, bad JSON, timeouts
        result = {"status": "unavailable"}
    _remember(_age_cache, domain, result)
    return result


def expand_url(url: str) -> ExpandResult:
    """Follow redirects safely (see safe_fetch). Cached for an hour."""
    now = time.time()
    if url in _expand_cache and now - _expand_cache[url][0] < TTL:
        return _expand_cache[url][1]
    result = expand(url)
    _remember(_expand_cache, url, result)
    return result
