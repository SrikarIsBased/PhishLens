"""Threat-intelligence providers behind one interface, with caching, rate limits and timeouts.

Each provider is enabled only when its key is configured (OpenPhish needs no key: we download its
public feed and look URLs up locally, so the URL never leaves PhishLens).

Privacy note: providers that need a key (Safe Browsing, URLhaus, PhishTank, VirusTotal) receive the
scanned URL. They are off unless the operator adds the key. VirusTotal is only *queried* for an
existing report; PhishLens never submits URLs to it (submissions become public).

Results are evidence, not proof: being on a blocklist is strong; NOT being on one proves nothing,
so a clean intel result never lowers the risk score.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field

from .security import RateLimiter

log = logging.getLogger("phishlens.intel")
UA = "PhishLens/0.3 (+https://github.com/SrikarIsBased/PhishLens)"
TOTAL_TIMEOUT = float(os.getenv("PHISHLENS_INTEL_TIMEOUT", "6"))
POSITIVE_TTL, NEGATIVE_TTL = 6 * 3600, 30 * 60


@dataclass
class IntelResult:
    provider: str
    status: str            # listed | suspicious | not_listed | error | skipped
    detail: str = ""
    categories: list[str] = field(default_factory=list)
    reference: str | None = None   # link to the provider's public record, when there is one

    def to_dict(self) -> dict:
        return asdict(self)


def _http(url: str, data: dict | bytes | None = None, headers: dict | None = None, timeout: float = 5.0) -> dict:
    """Request to a FIXED provider API host (never a user-supplied address)."""
    body = None
    h = {"User-Agent": UA, "Accept": "application/json", **(headers or {})}
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode()
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif isinstance(data, bytes):
        body = data
    req = urllib.request.Request(url, data=body, headers=h, method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https API hosts only
        return json.loads(r.read(2 * 1024 * 1024) or b"{}")


class Provider:
    name = "base"
    env_key: str | None = None
    per_minute = 60

    def __init__(self):
        self.limiter = RateLimiter(self.per_minute, window=60)

    @property
    def key(self) -> str | None:
        return os.getenv(self.env_key) if self.env_key else None

    def enabled(self) -> bool:
        return bool(self.key)

    def lookup(self, url: str, host: str) -> IntelResult:  # pragma: no cover - interface
        raise NotImplementedError


class SafeBrowsing(Provider):
    name, env_key, per_minute = "Google Safe Browsing", "PHISHLENS_SAFE_BROWSING_KEY", 60
    TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]

    def lookup(self, url, host):
        body = json.dumps({"client": {"clientId": "phishlens", "clientVersion": "0.3"},
                           "threatInfo": {"threatTypes": self.TYPES, "platformTypes": ["ANY_PLATFORM"],
                                          "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}}).encode()
        r = _http("https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + urllib.parse.quote(self.key),
                  body, {"Content-Type": "application/json"})
        matches = r.get("matches") or []
        if not matches:
            return IntelResult(self.name, "not_listed")
        cats = sorted({m.get("threatType", "?") for m in matches})
        return IntelResult(self.name, "listed", "Google flags this URL as " + ", ".join(c.lower().replace("_", " ") for c in cats) + ".", cats)


class URLhaus(Provider):
    name, env_key, per_minute = "URLhaus (abuse.ch)", "PHISHLENS_URLHAUS_KEY", 60

    def lookup(self, url, host):
        r = _http("https://urlhaus-api.abuse.ch/v1/url/", {"url": url}, {"Auth-Key": self.key})
        status = r.get("query_status") or r.get("query_staus")
        if status == "ok":
            tags = r.get("tags") or []
            return IntelResult(self.name, "listed",
                               f"Known malware distribution URL ({r.get('url_status', 'unknown')} as of the last check).",
                               ["malware_download", *tags][:6], r.get("urlhaus_reference"))
        if status in ("no_results", "invalid_url"):
            return IntelResult(self.name, "not_listed")
        return IntelResult(self.name, "error", f"Unexpected response: {status}")


class PhishTank(Provider):
    """New PhishTank registrations have been closed for years; this works for operators who have an app key."""
    name, env_key, per_minute = "PhishTank", "PHISHLENS_PHISHTANK_KEY", 20

    def lookup(self, url, host):
        r = _http("https://checkurl.phishtank.com/checkurl/",
                  {"url": url, "format": "json", "app_key": self.key},
                  {"User-Agent": "phishtank/phishlens"})
        res = r.get("results") or {}
        if res.get("in_database") and res.get("valid") in (True, "true", "y"):
            return IntelResult(self.name, "listed", "Verified phishing site in the PhishTank community database.",
                               ["phishing"], res.get("phish_detail_page"))
        if res.get("in_database"):
            return IntelResult(self.name, "suspicious", "Reported to PhishTank but not (yet) verified.", ["phishing"],
                               res.get("phish_detail_page"))
        return IntelResult(self.name, "not_listed")


class VirusTotal(Provider):
    name, env_key, per_minute = "VirusTotal", "PHISHLENS_VIRUSTOTAL_KEY", 4   # public API: 4/min, 500/day

    def lookup(self, url, host):
        uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            r = _http(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": self.key})
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return IntelResult(self.name, "not_listed", "No existing VirusTotal report for this URL.")
            raise
        stats = (r.get("data", {}).get("attributes", {}) or {}).get("last_analysis_stats", {}) or {}
        bad, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 0
        ref = f"https://www.virustotal.com/gui/url/{uid}"
        if bad >= 3:
            return IntelResult(self.name, "listed", f"{bad} of {total} security vendors flag this URL as malicious.", ["malicious"], ref)
        if bad or sus:
            return IntelResult(self.name, "suspicious", f"{bad} malicious and {sus} suspicious detections out of {total} vendors.", [], ref)
        return IntelResult(self.name, "not_listed", f"0 of {total} vendors flag it.", [], ref)


class OpenPhish(Provider):
    """Free community feed, downloaded in the background and searched locally (no URL is sent out)."""
    name, per_minute = "OpenPhish", 10_000
    FEED = "https://openphish.com/feed.txt"
    REFRESH = 6 * 3600

    def __init__(self):
        super().__init__()
        self._urls: set[str] = set()
        self._hosts: set[str] = set()
        self._loaded_at = 0.0
        self._loading = threading.Lock()

    def enabled(self):
        return os.getenv("PHISHLENS_OPENPHISH", "1") == "1"

    def _refresh(self):
        if not self._loading.acquire(blocking=False):
            return
        try:
            req = urllib.request.Request(self.FEED, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310 - fixed feed URL
                lines = r.read(10 * 1024 * 1024).decode("utf-8", "replace").split()
            urls = {u.strip().rstrip("/").lower() for u in lines if u.startswith("http")}
            self._urls = urls
            self._hosts = {urllib.parse.urlsplit(u).hostname or "" for u in urls} - {""}
            self._loaded_at = time.time()
            log.info("OpenPhish feed loaded: %d URLs", len(urls))
        except Exception as e:  # feed down: keep the old copy
            log.warning("OpenPhish feed refresh failed: %s", type(e).__name__)
            self._loaded_at = time.time() - self.REFRESH + 600  # retry in 10 minutes
        finally:
            self._loading.release()

    def lookup(self, url, host):
        if time.time() - self._loaded_at > self.REFRESH:
            threading.Thread(target=self._refresh, daemon=True).start()
        if not self._urls:
            return IntelResult(self.name, "skipped", "Feed not downloaded yet.")
        u = url.rstrip("/").lower()
        if u in self._urls:
            return IntelResult(self.name, "listed", "This exact URL is in the OpenPhish phishing feed.", ["phishing"])
        if host and host.lower() in self._hosts:
            return IntelResult(self.name, "suspicious", "Other phishing URLs on this host are in the OpenPhish feed.", ["phishing"])
        return IntelResult(self.name, "not_listed")


PROVIDERS: list[Provider] = [SafeBrowsing(), URLhaus(), PhishTank(), VirusTotal(), OpenPhish()]
_cache: dict[tuple[str, str], tuple[float, IntelResult]] = {}
_cache_lock = threading.Lock()
_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="intel")


def _cached(p: Provider, url: str, host: str) -> IntelResult:
    key = (p.name, url)
    now = time.time()
    with _cache_lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return hit[1]
    if p.limiter.hit("global"):
        return IntelResult(p.name, "skipped", "Rate limit reached for this provider; try again shortly.")
    try:
        res = p.lookup(url, host)
    except Exception as e:
        log.warning("%s lookup failed: %s", p.name, type(e).__name__)  # never log the URL itself
        return IntelResult(p.name, "error", "Lookup failed.")
    if res.status in ("listed", "suspicious", "not_listed"):
        ttl = POSITIVE_TTL if res.status != "not_listed" else NEGATIVE_TTL
        with _cache_lock:
            if len(_cache) > 20_000:
                _cache.clear()
            _cache[key] = (now + ttl, res)
    return res


def check(url: str, host: str, providers: list[Provider] | None = None) -> list[IntelResult]:
    """Query every enabled provider in parallel; whatever isn't back in TOTAL_TIMEOUT is reported as skipped."""
    active = [p for p in (providers if providers is not None else PROVIDERS) if p.enabled()]
    if not active:
        return []
    futures = {_pool.submit(_cached, p, url, host): p for p in active}
    done, _ = wait(futures, timeout=TOTAL_TIMEOUT)
    out = []
    for f, p in futures.items():
        out.append(f.result() if f in done else IntelResult(p.name, "skipped", "Timed out."))
    return out


def status() -> list[dict]:
    """Which providers are configured (for /api/health and the admin page). Never exposes keys."""
    return [{"provider": p.name, "enabled": p.enabled(), "needs_key": p.env_key is not None} for p in PROVIDERS]
