"""English templates for evidence explanations that contain values.

Each piece of evidence carries `key` (its template) and `params` (the values), so the UI and the
PDF report can render it in Hindi or Telugu from app/locales/*.json. Evidence with fixed text
(no values) uses its label as key and needs no entry here.
"""
TEMPLATES: dict[str, str] = {
    # URL rules
    "Raw IP address": "The link points to {host} instead of a named website. Legitimate services almost never do this.",
    "URL shortener": "{host} hides the final destination. Until we know where it leads, treat it as suspicious.",
    "High-risk domain ending": ".{tld} domains are cheap and heavily abused for phishing.",
    "Too many subdomains": "'{host}' stacks {count} subdomains, a common trick to put a brand name in front of a fake domain.",
    "Very long URL": "The link is {length} characters long, often used to hide the real domain.",
    "Free hosting / user-content platform": "The page is hosted on {platform}, where anyone can publish a page in minutes. Phishing kits often live here.",
    "Look-alike brand domain": "'{domain}' imitates {brand} (official: {official}).",
    "Brand name on unofficial site": "The link mentions {brand} but is hosted on '{domain}', not {official}.",
    "Phishing keywords in link": "Contains: {words}.",
    "Unusual port": "The site runs on port {port}, uncommon for genuine services.",
    "Official domain": "{domain} belongs to {brand}.",
    "Popular, well-established website": "{domain} is among the 20,000 most visited sites worldwide (Tranco list). Popular is not the same as safe, but phishing sites are almost never this popular.",
    # UPI
    "Unfamiliar UPI handle": "'@{handle}' is not a common bank/app handle. Double-check who you are paying.",
    "Amount pre-filled": "Scanning this QR will request a payment of ₹{amount}. Scanning a QR always SENDS money, it never receives it.",
    "Name does not match UPI ID": "Display name mentions {brand} but money goes to {vpa}.",
    "Bait in payment note": "Note says '{note}'. You never pay to receive a refund or prize.",
    # live checks
    "Shortener has blocked this link": "{host} itself redirects to a spam/abuse warning page: the link was reported as malicious.",
    "Short link expanded": "It really leads to {url} after {hops} redirect(s). That destination scored {score}/100 ({verdict}).",
    "Newly registered domain": "{domain} was registered only {days} day(s) ago ({created}). Most phishing domains are used within weeks of registration.",
    "Recently registered domain": "{domain} was registered {days} days ago ({created}).",
    "Long-established domain": "{domain} has existed since {created} ({years} years). Old domains are less likely to be throwaway phishing sites.",
    "Domain not registered": "No registration record exists for {domain}. The site may have been taken down, or the link is fake.",
    "On a threat blocklist": "{details}",
    "Reported to threat intelligence": "{details}",
    # ML
    "ML model not used": "The classifier rated the name {pct}% phishing-like, but the domain is verified/well-established, so that is ignored.",
    "ML model flags this URL": "Our hostname classifier (trained on 219k labelled sites) rates it {pct}% phishing-like.",
    "ML model: name looks normal": "Our hostname classifier rates it only {pct}% phishing-like.",
    "Destination is verified": "The real destination ({url}) is an official or well-established site.",
    # messages
    "Suspicious link inside message": "{url} scored {score}/100 ({verdict}) on its own.",
    # email
    "Dangerous attachment": "'{filename}' is a program or script (.{ext}). Opening it can install malware. Never open it.",
    "Double file extension": "'{filename}' pretends to be a .{fake_ext} file but is really .{ext}.",
    "Macro-enabled Office file": "'{filename}' can run macros, a common way to deliver malware.",
    "HTML attachment": "'{filename}' opens a web page from your disk, a common trick to show a fake login page that link scanners can't see.",
    "Compressed attachment": "'{filename}' is an archive; malware is often hidden inside archives to avoid scanners.",
    "DMARC failed": "The receiving mail server reports the sender domain's DMARC check FAILED: the message is probably not really from {domain}.",
    "SPF failed": "The receiving mail server reports SPF {result}: the sending server is not authorised to send for this domain.",
    "Sender authentication passed": "SPF, DKIM and DMARC all passed for {domain}, as reported by the receiving server. This proves the domain, not that the domain is honest.",
    "Sender impersonates a brand|free": "The {where} mentions {brand}, but the email comes from {domain}, a free personal mailbox.",
    "Sender impersonates a brand|domain": "The {where} mentions {brand}, but the email comes from {domain}, not {official}.",
    "Verified brand sender": "Sent from {domain}, an official {brand} domain, and DMARC passed.",
    "Fake address in sender name": "The display name shows '{name}' but the real address is {address}.",
    "Replies go somewhere else": "Reply-To is {reply_to}, a different domain from the sender ({domain}). Scammers use this to receive your answer.",
    "Return-Path differs from sender": "Bounces go to {bounce_domain}, not {domain}.",
    "Link text lies about destination": "The link shows '{shown}' but really opens {real}.",
    "Established sender domain": "{domain} is a well-established domain and DMARC passed.",
}
