"""Optional live lookups: domain registration age (RDAP) and short-link expansion.

Both are best-effort with short timeouts and an in-memory cache. If the network is
down, scans still work using the offline rules and model.

Safety: short links are expanded with HEAD requests only (no page body is downloaded,
no scripts run), at most MAX_HOPS redirects.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urljoin

TIMEOUT = 4
MAX_HOPS = 5
UA = "PhishLens/0.1 (+https://github.com/SrikarIsBased/PhishLens)"
_age_cache: dict[str, tuple[float, dict]] = {}
_expand_cache: dict[str, tuple[float, list[str]]] = {}
TTL = 3600


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def domain_age(domain: str) -> dict:
    """Return {"status": "ok"|"not_found"|"unavailable", "created": iso, "age_days": int}."""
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
    _age_cache[domain] = (now, result)
    return result


def expand_url(url: str) -> list[str]:
    """Follow redirects with HEAD requests. Returns the chain [url, hop1, ..., final]."""
    now = time.time()
    if url in _expand_cache and now - _expand_cache[url][0] < TTL:
        return _expand_cache[url][1]
    chain = [url]
    current = url
    for _ in range(MAX_HOPS):
        try:
            req = urllib.request.Request(current, method="HEAD", headers={"User-Agent": UA})
            with _opener.open(req, timeout=TIMEOUT):
                break  # 2xx: final destination
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location") if e.code in (301, 302, 303, 307, 308) else None
            if not loc:
                break
            current = urljoin(current, loc)
            chain.append(current)
        except Exception:
            break
    _expand_cache[url] = (now, chain)
    return chain
