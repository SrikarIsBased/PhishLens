"""Email analysis (offline: live lookups off). Demo .eml files live in frontend/public/demo."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.scoring import score_email

DEMO = Path(__file__).resolve().parents[2] / "frontend" / "public" / "demo"
client = TestClient(app)


def load(name):
    return (DEMO / name).read_bytes()


def labels(r):
    return {e["label"] for e in r["evidence"]}


def test_fake_sbi_email_is_malicious():
    r = score_email(load("email-fake-sbi.eml"))
    assert r["verdict"] == "Malicious"
    found = labels(r)
    for expected in ("DMARC failed", "Sender impersonates a brand", "Replies go somewhere else",
                     "Link text lies about destination", "HTML attachment"):
        assert expected in found, expected
    d = r["details"]
    assert d["authentication"]["dmarc"] == "fail" and d["from"]["address"].endswith("@gmail.com")
    assert d["attachments"][0]["filename"] == "KYC_Form.html"
    assert r["links"] and r["links"][0]["input"].startswith("http://sbi-kyc-update.online")


def test_double_extension_attachment():
    r = score_email(load("email-invoice-malware.eml"))
    assert "Dangerous attachment" in labels(r)
    assert r["verdict"] == "Malicious"


def test_genuine_amazon_email_is_safe():
    r = score_email(load("email-genuine-amazon.eml"))
    assert r["verdict"] == "Safe", [(e["label"], e["weight"]) for e in r["evidence"]]
    assert r["details"]["authentication"] == {"spf": "pass", "dkim": "pass", "dmarc": "pass", "source": "Authentication-Results"}


def test_no_auth_headers_never_safe():
    raw = b"From: Friend <friend@example.org>\nSubject: lunch\n\nAre we meeting at 1 pm tomorrow near the canteen?"
    r = score_email(raw)
    assert r["verdict"] == "Unknown"
    assert "No authentication results" in labels(r)


def test_fake_address_in_display_name():
    raw = b'From: "support@paypal.com" <x9@mailbox.example.net>\nSubject: hi\n\nPlease check your account details.'
    assert "Fake address in sender name" in labels(score_email(raw))


def test_not_an_email_rejected():
    with pytest.raises(ValueError):
        score_email(b"just some random words without headers")


def test_attachments_are_never_decoded_to_disk(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    score_email(load("email-invoice-malware.eml"))
    assert list(tmp_path.iterdir()) == []


def test_email_endpoint():
    r = client.post("/api/scan/email", files={"file": ("m.eml", load("email-fake-sbi.eml"), "message/rfc822")},
                    data={"live": "false"})
    assert r.status_code == 200
    body = r.json()
    assert body["kind"] == "email" and body["verdict"] == "Malicious" and body["scan_id"]
    bad = client.post("/api/scan/email", files={"file": ("x.eml", b"hello", "message/rfc822")}, data={"live": "false"})
    assert bad.status_code == 400
