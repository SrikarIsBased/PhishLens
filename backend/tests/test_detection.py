"""Behaviour tests for the detection engine (offline: no live lookups)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.rules import analyze_upi, levenshtein  # noqa: E402
from app.scoring import score_message, score_upi, score_url  # noqa: E402

HIGH, SUSP, SAFE, UNKNOWN = "Malicious", "Suspicious", "Safe", "Unknown"


def labels(r):
    return {e["label"] for e in r["evidence"]}


# ---------- URLs ----------

@pytest.mark.parametrize("url", [
    "http://sbi-kyc-update.online/login/verify.php",
    "https://paytrn-rewards.xyz/claim",
    "http://185.220.101.45/hdfcbank/netbanking/login",
    "https://icici-secure-app.top/download/iMobile.apk",
    "http://hdfc-netbanking-secure.top/login.php",
    "https://amaz0n-offers.shop/deal",
])
def test_phishing_urls_are_high_risk(url):
    assert score_url(url)["verdict"] == HIGH


@pytest.mark.parametrize("url", [
    "https://onlinesbi.sbi/", "https://www.amazon.in/gp/your-account/order-history",
    "https://github.com/login", "https://stackoverflow.com/questions/1",
    "https://www.linkedin.com/in/someone", "https://login.microsoftonline.com",
    "https://www.hdfcbank.com/personal/pay/cards",
])
def test_legitimate_urls_are_safe(url):
    assert score_url(url)["verdict"] == SAFE


def test_brand_substring_is_not_impersonation():
    # "apple" inside "pineapple" must not count as an Apple look-alike
    r = score_url("https://pineapple.com")
    assert r["verdict"] in (SAFE, UNKNOWN)
    assert not any(e["category"] == "brand" for e in r["evidence"])


def test_lookalike_brand_detected():
    assert "Look-alike brand domain" in labels(score_url("https://paytrn-rewards.xyz/claim"))
    assert "Look-alike brand domain" in labels(score_url("https://amaz0n.in/deal"))


def test_brand_on_unofficial_domain():
    assert "Brand name on unofficial site" in labels(score_url("http://hdfcbank-netbanking.com"))


def test_ip_shortener_punycode_apk():
    assert "Raw IP address" in labels(score_url("http://10.0.0.1/login"))
    assert "URL shortener" in labels(score_url("https://bit.ly/abc"))
    assert "Punycode / look-alike characters" in labels(score_url("http://xn--pytm-qra.com/"))
    assert "Direct app/program download" in labels(score_url("https://x.example/app.apk"))


def test_free_hosting_platform_is_not_trusted():
    r = score_url("https://sbi-rewards.web.app/login")
    assert "Free hosting / user-content platform" in labels(r)
    assert "Popular, well-established website" not in labels(r)
    assert r["verdict"] == HIGH


def test_score_is_sum_of_evidence_weights():
    for u in ["http://sbi-kyc-update.online/login", "https://bit.ly/abc", "https://kyc-verify-now.in"]:
        r = score_url(u)
        total = sum(e["weight"] for e in r["evidence"])
        assert r["risk_score"] == max(0, min(100, total))


def test_ml_alone_cannot_reach_high_risk():
    from app.scoring import ml_weight
    assert ml_weight(1.0) < 60
    assert ml_weight(0.0) <= 0


# ---------- messages ----------

@pytest.mark.parametrize("text", [
    "Dear Customer, your SBI account will be BLOCKED today due to pending KYC. Update immediately and share the OTP.",
    "Congratulations! You won Rs 5000 cashback. To receive the amount approve the collect request and enter UPI PIN.",
    "This is CBI cyber crime department. Arrest warrant issued. Install AnyDesk and keep this confidential.",
    "Dear consumer your electricity power will be disconnected tonight. Contact our electricity officer 9876543210",
])
def test_scam_messages_are_high_risk(text):
    assert score_message(text)["verdict"] == HIGH


def test_genuine_message_is_not_flagged_but_not_called_safe():
    r = score_message("Your Amazon order has been shipped and will arrive on Friday. Track it in the Amazon app.")
    assert r["verdict"] == UNKNOWN  # no warning signs, but nothing proves it genuine
    assert r["risk_score"] < 30


def test_highlights_point_at_the_right_words():
    text = "Please share the OTP now"
    r = score_message(text)
    spans = [text[h["start"]:h["end"]].lower() for h in r["highlights"]]
    assert any("otp" in s for s in spans)


def test_short_text_is_inconclusive():
    assert score_message("hi")["verdict"] == UNKNOWN


def test_message_links_are_scored():
    r = score_message("Update KYC at http://sbi-kyc-update.online/login now")
    assert r["links"] and r["links"][0]["verdict"] == HIGH


# ---------- UPI ----------

def test_refund_upi_qr_is_high_risk():
    r = score_upi("upi://pay?pa=refund.desk7781@ybl&pn=PhonePe%20Refund%20Team&am=4999&tn=Scan%20to%20receive%20refund")
    assert r["verdict"] == HIGH
    assert "Name does not match UPI ID" in labels(r)


def test_normal_shop_upi_is_unknown_not_safe():
    assert score_upi("upi://pay?pa=sharmagenstore@okaxis&pn=Sharma%20General%20Store")["verdict"] == UNKNOWN


def test_upi_parsing():
    _, info = analyze_upi("upi://pay?pa=a@ybl&pn=Shop&am=10")
    assert info["payee_vpa"] == "a@ybl" and info["amount"] == "10"


def test_levenshtein():
    assert levenshtein("paytm", "paytn") == 1
    assert levenshtein("", "abc") == 3


# ---------- verdict policy ----------

def test_no_evidence_is_never_safe():
    from app.scoring import verdict_for
    assert verdict_for(0, []) == UNKNOWN


def test_ml_alone_never_makes_safe():
    from app.rules import Evidence
    from app.scoring import verdict_for
    assert verdict_for(0, [Evidence("ML model: name looks normal", "", -10, "ml")]) == UNKNOWN


def test_unregistered_lookalike_without_trust_is_unknown_or_worse():
    r = score_url("https://some-random-unvisited-site-zz.com")
    assert r["verdict"] in (UNKNOWN, SUSP, HIGH)


def test_results_carry_versions():
    from app.config import SCORING_VERSION
    r = score_url("https://github.com")
    assert r["versions"]["scoring"] == SCORING_VERSION
