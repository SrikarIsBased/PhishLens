"""SSRF protections. No real network traffic: DNS and HEAD are monkeypatched."""
import pytest

from app import safe_fetch
from app.safe_fetch import BlockedRequest, check_url, expand, is_public_ip


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
    "100.64.0.1", "0.0.0.0", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "224.0.0.1",
])
def test_internal_ips_are_not_public(ip):
    assert not is_public_ip(ip)


def test_public_ip_allowed():
    assert is_public_ip("93.184.216.34")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/", "http://10.0.0.5/admin", "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/", "http://example.com:8080/", "ftp://example.com/", "file:///etc/passwd",
    "javascript:alert(1)", "http:///nohost",
])
def test_blocked_targets(url):
    with pytest.raises(BlockedRequest):
        check_url(url)


def test_hostname_resolving_to_private_is_blocked(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 80))])
    with pytest.raises(BlockedRequest):
        check_url("http://localhost/")


def test_mixed_public_and_private_dns_is_blocked(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo", lambda *a, **k: [
        (2, 1, 6, "", ("93.184.216.34", 80)), (2, 1, 6, "", ("10.0.0.1", 80))])
    with pytest.raises(BlockedRequest):
        check_url("http://rebind.example/")


def test_connection_is_pinned_to_checked_ip(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))])
    t = check_url("https://short.example/abc?x=1")
    assert (t.ip, t.host, t.port, t.path) == ("93.184.216.34", "short.example", 443, "/abc?x=1")


def _fake_dns(table):
    def gai(host, port, *a, **k):
        return [(2, 1, 6, "", (table[host], port))]
    return gai


def test_redirect_to_private_address_is_refused(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo",
                        _fake_dns({"short.example": "93.184.216.34", "internal.example": "192.168.0.10"}))
    contacted = []

    def head(t, timeout):
        contacted.append(t.host)
        return 302, "http://internal.example/admin"
    monkeypatch.setattr(safe_fetch, "head_once", head)
    res = expand("https://short.example/x")
    assert contacted == ["short.example"]  # never connected to the internal host
    assert res.chain[-1] == "http://internal.example/admin"
    assert res.stopped and "private or internal" in res.stopped


def test_redirect_to_metadata_ip_literal_is_refused(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo", _fake_dns({"short.example": "93.184.216.34"}))
    monkeypatch.setattr(safe_fetch, "head_once", lambda t, timeout: (301, "http://169.254.169.254/latest/"))
    res = expand("https://short.example/x")
    assert res.stopped.startswith("blocked")


def test_redirect_loop_is_capped(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo", _fake_dns({"a.example": "93.184.216.34"}))
    monkeypatch.setattr(safe_fetch, "head_once", lambda t, timeout: (302, "/again"))
    res = expand("https://a.example/")
    assert res.stopped == "too many redirects"
    assert len(res.chain) == safe_fetch.MAX_REDIRECTS + 2


def test_scoring_flags_short_link_to_internal_address(monkeypatch):
    from app import scoring
    monkeypatch.setattr(scoring, "expand_url", lambda url: safe_fetch.ExpandResult(
        [url, "http://192.168.0.1/"], "blocked: Private or internal IP address"))
    r = scoring.score_url("https://bit.ly/abc123", live=True)
    labels = [e["label"] for e in r["evidence"]]
    assert "Short link points to an internal address" in labels
    assert r["risk_score"] >= 40


def test_normal_expansion(monkeypatch):
    monkeypatch.setattr(safe_fetch.socket, "getaddrinfo",
                        _fake_dns({"s.example": "93.184.216.34", "dest.example": "93.184.216.35"}))
    replies = {"s.example": (301, "https://dest.example/page"), "dest.example": (200, None)}
    monkeypatch.setattr(safe_fetch, "head_once", lambda t, timeout: replies[t.host])
    res = expand("https://s.example/q")
    assert res.chain == ["https://s.example/q", "https://dest.example/page"]
    assert res.stopped is None
