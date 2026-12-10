"""Threat-intel layer. No real API calls: provider HTTP is monkeypatched."""
import base64
import io
import json
import urllib.error

import pytest

from app import intel, scoring
from app.intel import IntelResult, OpenPhish, PhishTank, Provider, SafeBrowsing, URLhaus, VirusTotal


@pytest.fixture(autouse=True)
def clear_cache():
    intel._cache.clear()
    yield
    intel._cache.clear()


def test_providers_disabled_without_keys():
    assert not SafeBrowsing().enabled() and not URLhaus().enabled() and not VirusTotal().enabled()
    assert all("key" not in json.dumps(s).lower() or s["needs_key"] in (True, False) for s in intel.status())


def test_safe_browsing_match(monkeypatch):
    monkeypatch.setenv("PHISHLENS_SAFE_BROWSING_KEY", "test-key")
    seen = {}

    def fake(url, data=None, headers=None, timeout=5):
        seen["url"], seen["body"] = url, json.loads(data)
        return {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}
    monkeypatch.setattr(intel, "_http", fake)
    r = SafeBrowsing().lookup("http://bad.example/x", "bad.example")
    assert r.status == "listed" and "social engineering" in r.detail
    assert seen["body"]["threatInfo"]["threatEntries"] == [{"url": "http://bad.example/x"}]
    monkeypatch.setattr(intel, "_http", lambda *a, **k: {})
    assert SafeBrowsing().lookup("http://ok.example", "ok.example").status == "not_listed"


def test_urlhaus_parsing(monkeypatch):
    monkeypatch.setenv("PHISHLENS_URLHAUS_KEY", "k")
    monkeypatch.setattr(intel, "_http", lambda *a, **k: {"query_status": "ok", "url_status": "online", "tags": ["elf"],
                                                          "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"})
    r = URLhaus().lookup("http://x.example/a.sh", "x.example")
    assert r.status == "listed" and "elf" in r.categories and r.reference
    monkeypatch.setattr(intel, "_http", lambda *a, **k: {"query_status": "no_results"})
    assert URLhaus().lookup("http://x.example", "x.example").status == "not_listed"


def test_phishtank_parsing(monkeypatch):
    monkeypatch.setenv("PHISHLENS_PHISHTANK_KEY", "k")
    monkeypatch.setattr(intel, "_http", lambda *a, **k: {"results": {"in_database": True, "valid": True}})
    assert PhishTank().lookup("http://p.example", "p.example").status == "listed"


def test_virustotal_thresholds_and_404(monkeypatch):
    monkeypatch.setenv("PHISHLENS_VIRUSTOTAL_KEY", "k")
    calls = []

    def fake(url, data=None, headers=None, timeout=5):
        calls.append(url)
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 0, "harmless": 60}}}}
    monkeypatch.setattr(intel, "_http", fake)
    r = VirusTotal().lookup("http://v.example/", "v.example")
    assert r.status == "listed" and "5 of 65" in r.detail
    uid = base64.urlsafe_b64encode(b"http://v.example/").decode().rstrip("=")
    assert calls[0].endswith(uid)   # read-only report lookup; nothing is submitted

    def notfound(*a, **k):
        raise urllib.error.HTTPError("u", 404, "nf", {}, io.BytesIO(b""))
    monkeypatch.setattr(intel, "_http", notfound)
    assert VirusTotal().lookup("http://new.example", "new.example").status == "not_listed"


def test_openphish_local_lookup():
    op = OpenPhish()
    op._urls = {"http://phish.example/login"}
    op._hosts = {"phish.example"}
    op._loaded_at = 10 ** 12  # fresh: no download
    assert op.lookup("http://phish.example/login/", "phish.example").status == "listed"
    assert op.lookup("http://phish.example/other", "phish.example").status == "suspicious"
    assert op.lookup("http://fine.example/", "fine.example").status == "not_listed"


class Fake(Provider):
    def __init__(self, name, result=None, exc=None, delay=0):
        super().__init__()
        self.name, self._r, self._exc, self._delay = name, result, exc, delay

    def enabled(self):
        return True

    def lookup(self, url, host):
        import time
        time.sleep(self._delay)
        if self._exc:
            raise self._exc
        return IntelResult(self.name, self._r)


def test_check_handles_errors_timeouts_and_caching(monkeypatch):
    monkeypatch.setattr(intel, "TOTAL_TIMEOUT", 0.5)
    good = Fake("A", "listed")
    out = {r.provider: r.status for r in intel.check("http://z.example", "z.example",
                                                       [good, Fake("B", exc=RuntimeError("boom")), Fake("C", "listed", delay=2)])}
    assert out == {"A": "listed", "B": "error", "C": "skipped"}
    good._r = "not_listed"
    assert intel.check("http://z.example", "z.example", [good])[0].status == "listed"   # cached


def test_rate_limited_provider_is_skipped():
    p = Fake("R", "not_listed")
    p.limiter = intel.RateLimiter(1)
    intel.check("http://a.example", "a.example", [p])
    assert intel.check("http://b.example", "b.example", [p])[0].status == "skipped"


def test_listing_makes_url_malicious(monkeypatch):
    monkeypatch.setattr(intel, "check", lambda url, host: [IntelResult("Google Safe Browsing", "listed", "phishing")])
    monkeypatch.setattr(scoring, "domain_age", lambda reg: {"status": "unavailable"})
    r = scoring.score_url("https://harmless-looking-name.com/account", live=True)
    assert "On a threat blocklist" in {e["label"] for e in r["evidence"]}
    assert r["verdict"] == "Malicious"
    assert r["details"]["threat_intel"][0]["provider"] == "Google Safe Browsing"


def test_clean_intel_never_lowers_score(monkeypatch):
    monkeypatch.setattr(scoring, "domain_age", lambda reg: {"status": "unavailable"})
    monkeypatch.setattr(intel, "check", lambda url, host: [])
    base = scoring.score_url("http://sbi-kyc-update.online/login", live=True)["risk_score"]
    monkeypatch.setattr(intel, "check", lambda url, host: [IntelResult("X", "not_listed")])
    assert scoring.score_url("http://sbi-kyc-update.online/login", live=True)["risk_score"] == base
