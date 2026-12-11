"""Every evidence item, explanation template and piece of advice has a Hindi and Telugu
translation with exactly the same {placeholders}."""
import re
from pathlib import Path

import pytest

from app import i18n
from app.explain import TEMPLATES
from app.rules import MESSAGE_PATTERNS
from app.scoring import score_email, score_message, score_url

APP = Path(i18n.__file__).parent
SRC = "".join((APP / f).read_text(encoding="utf-8") for f in ("rules.py", "scoring.py", "email_analysis.py", "main.py"))
STATIC = dict(re.findall(r'Evidence\(\s*"((?:[^"\\]|\\.)*)",\s*\n?\s*"((?:[^"\\]|\\.)*)"', SRC))
STATIC.update({label: why for _, label, _, why in MESSAGE_PATTERNS})
RECS = re.findall(r'recs\.append\("((?:[^"\\]|\\.)*)"\)', SRC)
LABELS = set(STATIC) | {k.split("|")[0] for k in TEMPLATES}


@pytest.mark.parametrize("lang", ["hi", "te"])
def test_catalog_is_complete(lang):
    c = i18n.catalog(lang)
    assert not LABELS - set(c["labels"]), "missing labels"
    assert not (set(STATIC) | set(TEMPLATES)) - set(c["details"]), "missing details"
    assert not set(RECS) - set(c["recommendations"]), "missing advice"
    for key, tpl in TEMPLATES.items():
        assert i18n.placeholders(c["details"][key]) == i18n.placeholders(tpl), key
    for key in STATIC:
        assert not i18n.placeholders(c["details"][key]), key


def test_templates_render_and_localize():
    r = score_url("http://sbi-kyc-update.online/login", live=False)
    keys = {e["key"] for e in r["evidence"]}
    assert "Brand name on unofficial site" in keys or "Look-alike brand domain" in keys
    hi = i18n.localize(r, "hi")
    assert hi["verdict_label"] == "खतरनाक"
    assert all(e["detail"] for e in hi["evidence"])
    brand = next(e for e in hi["evidence"] if e["category"] == "brand")
    assert "SBI" in brand["detail"] and brand["label"] in i18n.catalog("hi")["labels"].values()
    assert i18n.localize(r, "en") is r


def test_message_and_email_localize():
    m = score_message("URGENT: your SBI KYC expires today. Share OTP to 9876543210", live=False)
    te = i18n.localize(m, "te")
    assert any("OTP" in e["label"] for e in te["evidence"])
    assert te["recommendations"][0] != m["recommendations"][0]
    raw = (Path(__file__).parents[2] / "frontend/public/demo/email-fake-sbi.eml").read_bytes()
    e = score_email(raw, live=False)
    hi = i18n.localize(e, "hi")
    imp = [x for x in hi["evidence"] if x["key"].startswith("Sender impersonates")]
    assert imp and ("प्रेषक का नाम" in imp[0]["detail"] or "विषय" in imp[0]["detail"])


def test_i18n_endpoint():
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    assert client.get("/api/i18n/hi").json()["labels"]["Urgency pressure"]
    assert client.get("/api/i18n/xx").status_code == 404
