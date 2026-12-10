"""Email (.eml / raw RFC 5322) analysis: headers, authentication results, links and attachments.

Safety: the message is only parsed. Attachments are never opened, decoded into files, or executed:
we read their declared name, type and size. Remote content (images, links) is never fetched here;
links are scored like any other URL (short-link expansion goes through safe_fetch).

About SPF/DKIM/DMARC: PhishLens does not re-verify signatures (that needs the original SMTP session
and live DNS). It reads the Authentication-Results / Received-SPF headers that the receiving mail
server added, and says so in the explanation.
"""
from __future__ import annotations

import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

from .rules import BRANDS, Evidence, owns, registered_domain, top_domains

FREE_MAIL = {"gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com",
             "live.com", "rediffmail.com", "aol.com", "proton.me", "protonmail.com", "icloud.com",
             "zoho.com", "gmx.com", "mail.com", "yandex.com"}
DANGEROUS_EXT = {"exe", "scr", "com", "bat", "cmd", "pif", "msi", "msix", "js", "jse", "vbs", "vbe", "wsf",
                 "hta", "ps1", "jar", "apk", "lnk", "iso", "img", "vhd", "cpl", "reg", "dll", "appx"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}
HTML_EXT = {"html", "htm", "shtml", "svg", "xhtml"}
MAX_BODY_CHARS = 20_000


class _HTMLText(HTMLParser):
    """Visible text plus (href, anchor text) pairs. Scripts/styles are skipped."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.links: list[list[str]] = []
        self._skip = 0
        self._a: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "head", "title"):
            self._skip += 1
        elif tag == "a":
            href = dict(attrs).get("href") or ""
            self._a = [href.strip(), ""]
        elif tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head", "title") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._a is not None:
            self.links.append(self._a)
            self._a = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._a is not None:
            self._a[1] += data


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(" >") if "@" in addr else ""


def _auth_results(msg: EmailMessage) -> dict:
    """Parse spf/dkim/dmarc verdicts from Authentication-Results (first = closest receiver)."""
    res = {"spf": None, "dkim": None, "dmarc": None, "source": None}
    headers = msg.get_all("Authentication-Results") or []
    if headers:
        h = str(headers[0]).lower()
        for k in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{k}\s*=\s*([a-z]+)", h)
            if m:
                res[k] = m.group(1)
        res["source"] = "Authentication-Results"
    if res["spf"] is None and msg.get("Received-SPF"):
        m = re.match(r"\s*([a-z]+)", str(msg.get("Received-SPF")).lower())
        if m:
            res["spf"], res["source"] = m.group(1), res["source"] or "Received-SPF"
    return res


def _brand_in(name: str) -> str | None:
    low = name.lower()
    for brand in BRANDS:
        if len(brand) >= 3 and re.search(rf"(?<![a-z]){re.escape(brand)}(?![a-z])", low):
            return brand
    return None


def _attachments(msg: EmailMessage) -> list[dict]:
    out = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fn = part.get_filename()
        disp = part.get_content_disposition()
        if not fn and disp != "attachment":
            continue
        payload = part.get_payload(decode=False)
        size = len(payload) * 3 // 4 if isinstance(payload, str) else 0  # base64 estimate, never decoded to disk
        out.append({"filename": (fn or "(unnamed)")[:200], "content_type": part.get_content_type(), "approx_bytes": size})
    return out


def _attachment_evidence(atts: list[dict]) -> list[Evidence]:
    ev = []
    for a in atts:
        name = a["filename"].lower()
        exts = [e for e in name.split(".")[1:] if e]
        ext = exts[-1] if exts else ""
        if ext in DANGEROUS_EXT:
            ev.append(Evidence("Dangerous attachment", f"'{a['filename']}' is a program or script (.{ext}). Opening it can install malware. Never open it.", 50, "attachment"))
        elif len(exts) >= 2 and exts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}:
            ev.append(Evidence("Double file extension", f"'{a['filename']}' pretends to be a .{exts[-2]} file but is really .{ext}.", 40, "attachment"))
        elif ext in MACRO_EXT:
            ev.append(Evidence("Macro-enabled Office file", f"'{a['filename']}' can run macros, a common way to deliver malware.", 30, "attachment"))
        elif ext in HTML_EXT:
            ev.append(Evidence("HTML attachment", f"'{a['filename']}' opens a web page from your disk, a common trick to show a fake login page that link scanners can't see.", 35, "attachment"))
        elif ext in ARCHIVE_EXT:
            ev.append(Evidence("Compressed attachment", f"'{a['filename']}' is an archive; malware is often hidden inside archives to avoid scanners.", 15, "attachment"))
    return ev


def parse_email(raw: bytes) -> tuple[list[Evidence], dict, str, list[str]]:
    """Returns (header/attachment evidence, details, body text for message rules, link URLs)."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not (msg.get("From") or msg.get("Subject") or msg.get("To")):
        raise ValueError("This doesn't look like an email. Upload a .eml file or paste the full message source with headers.")

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    reply_to = [a for _, a in getaddresses([str(x) for x in msg.get_all("Reply-To", [])]) if a]
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    from_dom = _domain(from_addr)
    from_reg = registered_domain(from_dom) if from_dom else ""
    auth = _auth_results(msg)
    subject = str(msg.get("Subject", ""))[:500]

    ev: list[Evidence] = []
    # --- authentication (as reported by the receiving server) ---
    src = "The receiving mail server"
    if auth["dmarc"] in ("fail",):
        ev.append(Evidence("DMARC failed", f"{src} reports the sender domain's DMARC check FAILED: the message is probably not really from {from_dom}.", 40, "auth"))
    if auth["spf"] in ("fail", "softfail"):
        ev.append(Evidence("SPF failed", f"{src} reports SPF {auth['spf']}: the sending server is not authorised to send for this domain.", 20 if auth["spf"] == "fail" else 10, "auth"))
    if auth["dkim"] in ("fail", "permerror"):
        ev.append(Evidence("DKIM signature invalid", f"{src} reports the DKIM signature did not verify: the message may have been altered or forged.", 20, "auth"))
    if auth["source"] is None:
        ev.append(Evidence("No authentication results", "The headers carry no SPF/DKIM/DMARC results, so the sender can't be confirmed. (Upload the full original message to include them.)", 0, "auth"))
    elif auth["spf"] == "pass" and auth["dkim"] == "pass" and auth["dmarc"] == "pass":
        ev.append(Evidence("Sender authentication passed", f"SPF, DKIM and DMARC all passed for {from_dom}, as reported by the receiving server. This proves the domain, not that the domain is honest.", -5, "auth"))

    # --- sender identity ---
    brand = _brand_in(from_name) or _brand_in(subject)
    if brand and from_dom and not owns(from_dom, BRANDS[brand]):
        where = "the sender name" if _brand_in(from_name) else "the subject"
        free = from_reg in FREE_MAIL
        ev.append(Evidence("Sender impersonates a brand",
                           f"{where.capitalize()} mentions {brand.upper()}, but the email comes from {from_dom}" +
                           (", a free personal mailbox." if free else f", not {', '.join(BRANDS[brand][:2])}."),
                           45 if free or _brand_in(from_name) else 25, "brand"))
    elif brand and from_dom and owns(from_dom, BRANDS[brand]) and auth["dmarc"] == "pass":
        ev.append(Evidence("Verified brand sender", f"Sent from {from_dom}, an official {brand.upper()} domain, and DMARC passed.", -40, "trust"))
    if re.search(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", from_name, re.I) and from_addr.lower() not in from_name.lower():
        ev.append(Evidence("Fake address in sender name", f"The display name shows '{from_name}' but the real address is {from_addr}.", 35, "brand"))
    rt_doms = {_domain(a) for a in reply_to}
    if from_dom and rt_doms and any(registered_domain(d) != from_reg for d in rt_doms if d):
        ev.append(Evidence("Replies go somewhere else", f"Reply-To is {', '.join(reply_to)}, a different domain from the sender ({from_dom}). Scammers use this to receive your answer.", 25, "header"))
    rp_dom = _domain(return_path)
    if from_dom and rp_dom and registered_domain(rp_dom) != from_reg and auth["dmarc"] != "pass":
        ev.append(Evidence("Return-Path differs from sender", f"Bounces go to {rp_dom}, not {from_dom}.", 5, "header"))

    # --- body ---
    plain, html = msg.get_body(preferencelist=("plain",)), msg.get_body(preferencelist=("html",))
    body_text, links = "", []
    if html is not None:
        p = _HTMLText()
        try:
            p.feed(html.get_content())
        except Exception:  # malformed HTML: fall back to whatever was parsed
            pass
        body_text = re.sub(r"[ \t\r\f\v]+", " ", "".join(p.text))
        body_text = re.sub(r"\n\s*\n+", "\n\n", body_text).strip()
        for href, anchor in p.links:
            if href.lower().startswith(("http://", "https://")):
                links.append(href)
                shown = re.search(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", anchor.strip(), re.I)
                real = re.match(r"https?://([^/:?#]+)", href, re.I)
                if shown and real and registered_domain(shown.group(1).lower()) != registered_domain(real.group(1).lower()):
                    ev.append(Evidence("Link text lies about destination",
                                       f"The link shows '{anchor.strip()[:80]}' but really opens {real.group(1)}.", 40, "link"))
    if plain is not None and not body_text:
        body_text = plain.get_content().strip()
    body_text = body_text[:MAX_BODY_CHARS]

    atts = _attachments(msg)
    ev += _attachment_evidence(atts)
    if from_reg and from_reg in top_domains() and from_reg not in FREE_MAIL and auth["dmarc"] == "pass" and not brand:
        ev.append(Evidence("Established sender domain", f"{from_reg} is a well-established domain and DMARC passed.", -15, "trust"))

    details = {"from": {"name": from_name, "address": from_addr}, "reply_to": reply_to, "return_path": return_path,
               "subject": subject, "date": str(msg.get("Date", "")), "to": str(msg.get("To", ""))[:300],
               "authentication": auth, "attachments": atts, "link_count": len(set(links))}
    seen, uniq = set(), []
    for u in links:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    return ev, details, (subject + "\n\n" + body_text).strip(), uniq
