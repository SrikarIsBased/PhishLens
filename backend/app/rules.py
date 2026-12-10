"""Rule-based checks for URLs, messages and UPI payment links.

Every check returns Evidence items so the UI can explain *why* something
was flagged and highlight the exact text that triggered it.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse, parse_qs, unquote

# --------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------

# Brands commonly impersonated in Indian phishing / scam campaigns,
# mapped to the domains they really own.
BRANDS: dict[str, list[str]] = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "onlinesbi.com"],
    "hdfc": ["hdfcbank.com", "hdfc.com", "hdfcbank.bank.in"],
    "icici": ["icicibank.com", "icici.bank.in"],
    "axis": ["axisbank.com", "axis.bank.in"],
    "kotak": ["kotak.com", "kotak.bank.in"],
    "paytm": ["paytm.com", "paytmbank.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com", "google.com"],
    "google": ["google.com", "google.co.in", "goo.gl"],
    "amazon": ["amazon.in", "amazon.com", "amzn.to", "amzn.in"],
    "flipkart": ["flipkart.com", "fkrt.it"],
    "irctc": ["irctc.co.in"],
    "indiapost": ["indiapost.gov.in"],
    "incometax": ["incometax.gov.in"],
    "uidai": ["uidai.gov.in"],
    "aadhaar": ["uidai.gov.in", "myaadhaar.uidai.gov.in"],
    "epfo": ["epfindia.gov.in"],
    "npci": ["npci.org.in"],
    "bhim": ["bhimupi.org.in", "npci.org.in"],
    "netflix": ["netflix.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "office365.com"],
    "apple": ["apple.com", "icloud.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "paypal": ["paypal.com"],
    "jio": ["jio.com"],
    "airtel": ["airtel.in"],
    "bescom": ["bescom.co.in"],
    "tsspdcl": ["tssouthernpower.com"],
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "t.ly",
    "s.id", "v.gd", "shorte.st", "bitly.com", "lnkd.in", "qr.ae", "surl.li",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work",
    "rest", "fit", "buzz", "country", "kim", "loan", "men", "online",
    "support", "live", "icu", "cyou", "sbs", "monster", "zip", "mov", "shop",
}

# Platforms where anyone can host a page: popularity says nothing about the page itself.
USER_CONTENT_HOSTS = {
    "amazonaws.com", "cloudfront.net", "github.io", "githubusercontent.com", "firebaseapp.com",
    "web.app", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "herokuapp.com",
    "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "000webhostapp.com",
    "azurewebsites.net", "windows.net", "appspot.com", "glitch.me", "replit.app", "repl.co",
    "ngrok-free.app", "ngrok.io", "ngrok.app", "duckdns.org", "r2.dev", "ipfs.io", "dweb.link",
    "square.site", "godaddysites.com", "webflow.io", "framer.app", "framer.website", "notion.site",
    "canva.site", "my.canva.site", "linktr.ee", "forms.gle", "sites.google.com", "storage.googleapis.com",
    "googleapis.com", "firebasestorage.googleapis.com", "surge.sh", "onrender.com", "fly.dev",
    "translate.goog", "dropboxusercontent.com", "sharepoint.com", "myshopify.com", "jimdosite.com",
    "yolasite.com", "strikingly.com", "mystrikingly.com", "tilda.ws", "carrd.co", "gitbook.io",
    "trycloudflare.com", "loca.lt", "serveo.net", "telegra.ph", "t.me",
}

_TOP_DOMAINS: set[str] | None = None


def top_domains() -> set[str]:
    """Top 20k registered domains from the Tranco list (popularity, not a safety guarantee)."""
    global _TOP_DOMAINS
    if _TOP_DOMAINS is None:
        from pathlib import Path
        p = Path(__file__).parent / "data" / "top_domains.txt"
        _TOP_DOMAINS = set(p.read_text().split()) if p.exists() else set()
    return _TOP_DOMAINS


def user_content_platform(host: str) -> str | None:
    for d in USER_CONTENT_HOSTS:
        if host == d or host.endswith("." + d):
            return d
    return None


URL_BAIT_WORDS = [
    "login", "signin", "verify", "verification", "update", "kyc", "secure",
    "account", "banking", "confirm", "wallet", "reward", "bonus", "refund",
    "unlock", "suspend", "otp", "password", "free", "gift", "claim",
]

# (pattern, label, weight, explanation) for message text.
MESSAGE_PATTERNS: list[tuple[str, str, int, str]] = [
    (r"\b(otp|one[\s-]?time[\s-]?password|cvv|upi\s*pin|m?pin|atm\s*pin|net\s*banking\s*password)\b",
     "Asks for OTP / PIN / CVV", 35,
     "Banks and UPI apps never ask you to share an OTP, PIN or CVV."),
    (r"\b(share|send|tell|forward|enter)\b.{0,30}\b(otp|code|pin|password|cvv)\b",
     "Requests you to share a secret code", 25,
     "Anyone asking you to forward a code is trying to take over your account or payment."),
    (r"\b(kyc|pan\s*card|aadhaar|aadhar)\b.{0,40}\b(update|expire[ds]?|pending|block|suspend|verify|link)",
     "Fake KYC / Aadhaar / PAN update", 30,
     "KYC updates are done in-branch or in the official app, never through an SMS link."),
    (r"\b(account|card|sim|number|wallet|connection|electricity|power)\b.{0,40}\b(block(ed)?|suspend(ed)?|deactivat\w*|disconnect\w*|frozen|freeze|closed)\b",
     "Threat of account / service suspension", 25,
     "Scammers create panic by threatening to block your account or cut a service."),
    (r"\b(urgent(ly)?|immediately|within\s+\d+\s*(hours?|hrs?|mins?|minutes?)|today\s+only|last\s+chance|act\s+now|expires?\s+(today|tonight|soon)|tonight|asap|final\s+(notice|warning|reminder))\b",
     "Urgency pressure", 15,
     "Artificial deadlines push you to act before you think."),
    (r"\b(won|winner|lottery|lucky\s*draw|jackpot|prize|cash\s*back|cashback|reward\s*points?|congratulations|selected)\b",
     "Prize / lottery / reward bait", 20,
     "Unexpected prizes that need you to click or pay first are a classic scam."),
    (r"\b(collect\s*request|approve\s+(the\s+)?(request|payment)|scan\s+(this|the)\s+qr|enter\s+(your\s+)?upi\s*pin\s+to\s+receive|to\s+receive\s+(the\s+)?(money|amount|payment|refund))\b",
     "'Pay to receive' UPI trick", 35,
     "You never need to enter your UPI PIN or scan a QR to RECEIVE money. PIN = money leaving your account."),
    (r"\b(refund|tax\s*refund|income\s*tax|electricity|bill\s+(was\s+|is\s+)?not\s+(updated|paid)|bill\s*(is\s*)?(unpaid|pending|overdue)|parcel|courier|customs|fedex|delivery\s*failed)\b",
     "Refund / bill / parcel pretext", 15,
     "Fake refunds, unpaid bills and stuck parcels are common lures."),
    (r"\b(work\s*from\s*home|part[\s-]?time\s*job|earn\s+(rs\.?|₹|inr)?\s*\d+|daily\s+income|like\s+(youtube\s+)?videos|task\s*based|telegram\s*task|investment\s*plan|double\s+your\s+money|guaranteed\s+returns?)\b",
     "Job / investment scam language", 25,
     "'Earn daily by liking videos' and guaranteed-return schemes are task and investment scams."),
    (r"\b(digital\s*arrest|cbi|police|customs\s*officer|narcotics|cyber\s*crime\s*(cell|department)|arrest\s*warrant|money\s*laundering|fedex\s*parcel)\b",
     "Impersonates police / officials", 30,
     "Police and agencies never 'arrest' anyone over a video call or demand money to close a case."),
    (r"\b(anydesk|teamviewer|quick\s*support|rustdesk|airdroid|screen\s*shar(e|ing)|download\s+(this|the)\s+app|install\s+(this|the)\s+(app|apk)|\.apk)\b",
     "Asks to install remote-access app / APK", 35,
     "Remote-access apps and unknown APKs give scammers full control of your phone."),
    (r"\b(join\s+(our|the|my)\s+(telegram|whatsapp)|telegram\s+(group|channel)|no\s+investment|contact\s+(our|the)\s+\w+\s+officer)\b",
     "Moves you to Telegram / WhatsApp / a private \"officer\"", 15,
     "Scammers move you off official channels to private groups or fake officers they control."),
    (r"\b(dear\s+(customer|consumer|user|sir|madam|account\s*holder|valued\s+\w+)|valued\s+customer)\b",
     "Generic greeting", 5,
     "Your real bank usually addresses you by name."),
    (r"\b(click|tap|visit|open)\b.{0,25}\b(link|below|here|url)\b",
     "Pushes you to click a link", 10,
     "Messages built around 'click here' want you on a page they control."),
    (r"\b(do\s*not\s+share\s+with\s+anyone|keep\s+(this\s+)?confidential|don'?t\s+tell)\b",
     "Secrecy request", 15,
     "Being told to keep things secret isolates you from people who would spot the scam."),
]

URL_RE = re.compile(r"((?:https?://|www\.)[^\s<>\"']+|\b(?:[a-z0-9-]+\.)+(?:com|in|net|org|xyz|top|ly|io|co|me|info|online|site|live|link|click|app|tk|ml|ga|cf|gq|shop)(?:/[^\s<>\"']*)?)", re.I)
UPI_ID_RE = re.compile(r"\b[a-z0-9.\-_]{2,256}@[a-z]{2,64}\b", re.I)
PHONE_RE = re.compile(r"(?:\+91[\s-]?)?\b[6-9]\d{9}\b")
AMOUNT_RE = re.compile(r"(?:rs\.?|₹|inr)\s?[\d,]+(?:\.\d+)?", re.I)

KNOWN_UPI_HANDLES = {
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm",
    "upi", "apl", "ptyes", "ptaxis", "pthdfc", "ptsbi", "axisbank", "icici",
    "sbi", "hdfcbank", "kotak", "yesbank", "fbl", "airtel", "jio", "freecharge",
    "axisb", "idfcbank", "indus", "pnb", "boi", "unionbank", "cnrb", "barodampay",
    "waaxis", "wahdfcbank", "waicici", "wasbi", "superyes", "abfspay", "naviaxis",
    "yapl", "rapl", "kbl", "aubank", "dbs", "hsbc", "sc", "citi", "federal",
}


@dataclass
class Evidence:
    label: str
    detail: str
    weight: int
    category: str = "rule"
    spans: list[list[int]] = field(default_factory=list)  # [start, end] in the input text

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


HOMOGLYPHS_MULTI = [("rn", "m"), ("vv", "w"), ("cl", "d")]
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l"})


def normalise_url(raw: str) -> str:
    raw = raw.strip().strip(".,;:!?)(]['\"")
    if not re.match(r"^[a-z][a-z0-9+.\-]*://", raw, re.I):
        raw = "http://" + raw
    return raw


def registered_domain(host: str) -> str:
    """Rough eTLD+1 without a public-suffix download (good enough for a demo)."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "gov", "org", "net", "ac", "edu", "nic", "bank", "res", "firm", "gen", "ind"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def owns(host: str, domains: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


# --------------------------------------------------------------------------
# URL analysis
# --------------------------------------------------------------------------

def analyze_url(raw_url: str) -> tuple[list[Evidence], dict]:
    url = normalise_url(raw_url)
    ev: list[Evidence] = []
    try:
        p = urlparse(url)
    except ValueError:
        return [Evidence("Malformed URL", "The link could not be parsed; treat it as unsafe.", 30)], {"url": url}

    host = (p.hostname or "").lower()
    info = {"url": url, "scheme": p.scheme, "host": host, "registered_domain": registered_domain(host) if host else ""}
    if not host:
        return [Evidence("No hostname", "The link has no valid website address.", 30)], info

    # IP address instead of a domain name
    try:
        ipaddress.ip_address(host)
        ev.append(Evidence("Raw IP address", f"The link points to {host} instead of a named website. Legitimate services almost never do this.", 35))
    except ValueError:
        pass

    if p.scheme == "http":
        ev.append(Evidence("No HTTPS", "The connection is not encrypted (http://). Never enter details on such a page.", 10))

    if "@" in p.netloc:
        ev.append(Evidence("'@' trick in URL", "Everything before '@' in a link is ignored by the browser. It is used to disguise the real destination.", 30))

    if host.startswith("xn--") or ".xn--" in host:
        ev.append(Evidence("Punycode / look-alike characters", "The domain uses encoded international characters that can imitate a real brand letter-for-letter.", 30))

    reg = info["registered_domain"]
    if reg in SHORTENERS or host in SHORTENERS:
        ev.append(Evidence("URL shortener", f"{host} hides the final destination. Until we know where it leads, treat it as suspicious.", 30))

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        ev.append(Evidence("High-risk domain ending", f".{tld} domains are cheap and heavily abused for phishing.", 15))

    subdomains = host.split(".")[:-2] if reg.count(".") == 1 else host.split(".")[:-3]
    if len(subdomains) >= 3:
        ev.append(Evidence("Too many subdomains", f"'{host}' stacks {len(subdomains)} subdomains, a common trick to put a brand name in front of a fake domain.", 15))

    if reg.count("-") >= 2 or host.count("-") >= 3:
        ev.append(Evidence("Many hyphens in domain", "Domains like secure-login-bank-update.com are typical of phishing kits.", 10))

    if len(url) > 100:
        ev.append(Evidence("Very long URL", f"The link is {len(url)} characters long, often used to hide the real domain.", 5))

    if re.search(r"\d", reg.split(".")[0]) and not ipaddress_like(host):
        ev.append(Evidence("Digits in domain name", "Numbers inside a brand-like name (e.g. paytm1, sbi4) are a common look-alike trick.", 5))

    platform = user_content_platform(host)
    popular = (reg in top_domains() or host in top_domains()) and not platform and reg not in SHORTENERS and host not in SHORTENERS
    info["popular_domain"] = popular
    if platform:
        ev.append(Evidence("Free hosting / user-content platform",
                           f"The page is hosted on {platform}, where anyone can publish a page in minutes. Phishing kits often live here.", 15))

    # Brand impersonation
    label = reg.split(".")[0] if not platform else host.split(".")[0]
    deglyphed = label.translate(HOMOGLYPHS)
    for a, b in HOMOGLYPHS_MULTI:
        deglyphed = deglyphed.replace(a, b)
    raw_tokens = {t for t in re.split(r"[-_.]", label) if t}
    tokens = raw_tokens | {t for t in re.split(r"[-_.]", deglyphed) if t}
    full_lower = (host + p.path + "?" + p.query).lower()
    for brand, domains in BRANDS.items():
        if owns(host, domains):
            info["official_brand"] = brand
            break
    if not info.get("official_brand") and not popular:
        for brand, domains in BRANDS.items():
            official_labels = {registered_domain(d).split(".")[0] for d in domains}
            if len(brand) < 3:
                continue
            # look-alike of the registered label
            for ol in official_labels | {brand}:
                if len(ol) >= 4 and label != ol and ol not in raw_tokens and (deglyphed == ol or ol in tokens or any(t != ol and abs(len(t) - len(ol)) <= 2 and levenshtein(t, ol) <= (1 if len(ol) <= 6 else 2) for t in tokens | {label, deglyphed})):
                    ev.append(Evidence("Look-alike brand domain", f"'{reg}' imitates {brand.upper()} (official: {', '.join(domains[:2])}).", 45, "brand"))
                    break
            else:
                if re.search(rf"(?<![a-z]){re.escape(brand)}(?![a-z])", full_lower) or (len(brand) >= 4 and (brand in raw_tokens or label.startswith(brand))) or (official_labels & raw_tokens):
                    ev.append(Evidence("Brand name on unofficial site", f"The link mentions {brand.upper()} but is hosted on '{reg}', not {', '.join(domains[:2])}.", 35, "brand"))
                else:
                    continue
            break

    bait = [w for w in URL_BAIT_WORDS if w in full_lower]
    if bait and not info.get("official_brand"):
        ev.append(Evidence("Phishing keywords in link", f"Contains: {', '.join(sorted(set(bait))[:6])}.", min(5 * len(bait), 15)))

    if re.search(r"\.(apk|exe|scr|bat|msi)(\?|$)", p.path.lower()):
        ev.append(Evidence("Direct app/program download", "The link downloads an installable file. Fake banking APKs steal SMS and OTPs.", 40))

    if p.port and p.port not in (80, 443):
        ev.append(Evidence("Unusual port", f"The site runs on port {p.port}, uncommon for genuine services.", 10))

    if info.get("official_brand"):
        ev.append(Evidence("Official domain", f"{reg} belongs to {info['official_brand'].upper()}.", -40, "trust"))
    elif popular:
        ev.append(Evidence("Popular, well-established website",
                           f"{reg} is among the 20,000 most visited sites worldwide (Tranco list). Popular is not the same as safe, but phishing sites are almost never this popular.",
                           -25, "trust"))

    return ev, info


def ipaddress_like(host: str) -> bool:
    return bool(re.fullmatch(r"[\d.]+", host))


# --------------------------------------------------------------------------
# UPI analysis
# --------------------------------------------------------------------------

def analyze_upi(uri: str) -> tuple[list[Evidence], dict]:
    ev: list[Evidence] = []
    p = urlparse(uri)
    q = {k.lower(): unquote(v[0]) for k, v in parse_qs(p.query).items()}
    pa = q.get("pa", "")
    pn = q.get("pn", "")
    am = q.get("am", "")
    note = q.get("tn", "")
    info = {"type": "upi", "payee_vpa": pa, "payee_name": pn, "amount": am, "note": note}

    if not pa:
        ev.append(Evidence("No payee UPI ID", "This UPI QR does not say who receives the money.", 30))
    else:
        handle = pa.split("@")[-1].lower()
        if handle not in KNOWN_UPI_HANDLES:
            ev.append(Evidence("Unfamiliar UPI handle", f"'@{handle}' is not a common bank/app handle. Double-check who you are paying.", 10))
        user = pa.split("@")[0].lower()
        if re.fullmatch(r"[6-9]\d{9}", user):
            ev.append(Evidence("Personal mobile-number UPI ID", "Payments go to an individual's phone-number UPI ID, not a registered business.", 5))

    if am:
        ev.append(Evidence("Amount pre-filled", f"Scanning this QR will request a payment of ₹{am}. Scanning a QR always SENDS money, it never receives it.", 15))

    text = f"{pn} {note}".lower()
    for brand, domains in BRANDS.items():
        if len(brand) >= 3 and brand in text:
            if pa and brand not in pa.lower():
                ev.append(Evidence("Name does not match UPI ID", f"Display name mentions {brand.upper()} but money goes to {pa}.", 30, "brand"))
            break
    if re.search(r"refund|prize|reward|cashback|lottery|kyc|receive|winning", text):
        ev.append(Evidence("Bait in payment note", f"Note says '{note or pn}'. You never pay to receive a refund or prize.", 30))
    return ev, info


# --------------------------------------------------------------------------
# Message analysis
# --------------------------------------------------------------------------

def analyze_message(text: str) -> tuple[list[Evidence], dict]:
    ev: list[Evidence] = []
    lower = text.lower()
    for pattern, label, weight, why in MESSAGE_PATTERNS:
        spans = [[m.start(), m.end()] for m in re.finditer(pattern, lower, re.I)]
        if spans:
            ev.append(Evidence(label, why, weight, "message", spans[:5]))

    urls = [(m.group(0), m.start(), m.end()) for m in URL_RE.finditer(text)]
    upi_ids = [m for m in UPI_ID_RE.finditer(text) if m.group(0).split("@")[-1].lower() in KNOWN_UPI_HANDLES]
    phones = list(PHONE_RE.finditer(text))
    amounts = list(AMOUNT_RE.finditer(text))

    if upi_ids:
        ev.append(Evidence("Contains a UPI ID", "The message asks you to pay or 'verify' via a UPI ID.", 10, "message",
                           [[m.start(), m.end()] for m in upi_ids]))
    if phones and re.search(r"call|contact|whatsapp|helpline|customer\s*care", lower):
        ev.append(Evidence("Unknown call-back number", "Official helplines are on the bank's website/card, not in random SMS.", 10, "message",
                           [[m.start(), m.end()] for m in phones]))
    if amounts and len(ev) > 0:
        ev.append(Evidence("Money amount mentioned", "Specific amounts make fake refunds, bills or prizes look real.", 5, "message",
                           [[m.start(), m.end()] for m in amounts]))

    # excessive caps / exclamation
    letters = [c for c in text if c.isalpha()]
    if len(letters) > 20 and sum(c.isupper() for c in letters) / len(letters) > 0.5:
        ev.append(Evidence("Shouting in capitals", "Lots of CAPITAL letters are used to create alarm.", 5, "message"))
    if text.count("!") >= 3:
        ev.append(Evidence("Excessive exclamation marks", "Pressure tactic to make you react emotionally.", 5, "message"))

    return ev, {"urls": [u[0] for u in urls], "url_spans": [[u[1], u[2]] for u in urls],
                "upi_ids": [m.group(0) for m in upi_ids], "phones": [m.group(0) for m in phones]}
