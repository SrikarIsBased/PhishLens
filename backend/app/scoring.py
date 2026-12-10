"""Combine rule evidence and the ML probability into one explainable verdict."""
from __future__ import annotations

from .email_analysis import parse_email
from .rules import Evidence, analyze_message, analyze_upi, analyze_url
from . import intel
from .config import MALICIOUS_AT, SCORING_VERSION, SUSPICIOUS_AT
from .ml import model_version, url_phish_probability
from .live import domain_age, expand_url
from urllib.parse import urlparse

from .rules import SHORTENERS


def clamp(x: float) -> int:
    return int(max(0, min(100, round(x))))


def has_positive_evidence(evidence: list[Evidence]) -> bool:
    """Real reasons to trust it: official/popular domain or a long registration history (never the ML alone)."""
    return any(e.weight <= 0 and e.category in ("trust", "age") for e in evidence)


def verdict_for(score: int, evidence: list[Evidence], inconclusive: bool = False) -> str:
    if score >= MALICIOUS_AT:
        return "Malicious"
    if score >= SUSPICIOUS_AT:
        return "Suspicious"
    if inconclusive or not has_positive_evidence(evidence):
        return "Unknown"
    return "Safe"


def recommendations(evidence: list[Evidence], verdict: str, kind: str) -> list[str]:
    labels = " ".join(e.label.lower() for e in evidence)
    recs: list[str] = []
    if verdict in ("Malicious", "Suspicious"):
        recs.append("Do not click the link, reply, or call any number in it.")
    if "otp" in labels or "secret code" in labels:
        recs.append("Never share an OTP, UPI PIN, CVV or password with anyone, even someone claiming to be from your bank.")
    if "pay to receive" in labels or kind == "upi":
        recs.append("Remember: entering your UPI PIN or scanning a QR always SENDS money. You never need it to receive money.")
    if "remote-access" in labels:
        recs.append("Do not install AnyDesk, TeamViewer or any APK someone sends you. Uninstall it if you already did.")
    if "kyc" in labels or "brand" in labels or "look-alike" in labels:
        recs.append("Open your bank or app directly (type the address yourself or use the official app) instead of using the link.")
    if "police" in labels:
        recs.append("There is no such thing as a 'digital arrest'. Hang up and call 1930 or your local police station.")
    if verdict == "Malicious":
        recs.append("If you already shared details or paid: call 1930 (National Cyber Crime Helpline) or report at cybercrime.gov.in, and inform your bank immediately.")
        recs.append("Report the sender number on Sanchar Saathi (sancharsaathi.gov.in → Chakshu).")
    if verdict == "Safe":
        recs.append("This is a verified or long-established site, but stay careful: verify unexpected requests through an official channel.")
    if verdict == "Unknown":
        recs.append("We found no strong warning signs, but we could not confirm it is safe. Verify with the organisation through its official website or app before sharing details or paying.")
    return recs


def _finish(kind: str, input_text: str, evidence: list[Evidence], score: int, extra: dict, inconclusive=False) -> dict:
    v = verdict_for(score, evidence, inconclusive)
    if v == "Unknown" and not any(e.weight > 0 for e in evidence) and not inconclusive:
        evidence = evidence + [Evidence("No warning signs, but not verified",
                                        "None of our checks found a scam signal, and nothing confirms it is genuine either.", 0)]
    evidence = sorted(evidence, key=lambda e: -abs(e.weight))
    return {
        "kind": kind,
        "input": input_text,
        "verdict": v,
        "risk_score": score,
        "versions": {"scoring": SCORING_VERSION, "model": model_version()},
        "evidence": [e.to_dict() for e in evidence],
        "recommendations": recommendations(evidence, v, kind),
        **extra,
    }


def ml_weight(prob: float) -> int:
    """Turn the model probability into points: up to +35 when confident it's phishing,
    down to -10 when confident it's normal. Alone it can reach 'Suspicious' but never 'High Risk'."""
    if prob >= 0.5:
        return round(35 * (prob - 0.5) / 0.5)
    return -round(10 * (0.5 - prob) / 0.5)


def live_checks(ev: list[Evidence], info: dict, trusted: bool, depth: int) -> None:
    host, reg = info.get("host", ""), info.get("registered_domain", "")
    if not host or not reg or host.replace(".", "").isdigit():
        return
    # 1. Short links: follow redirects (HEAD only) and score where they really go
    if (host in SHORTENERS or reg in SHORTENERS) and depth == 0:
        res = expand_url(info["url"])
        chain = res.chain
        info["redirect_chain"] = chain
        final_host = (urlparse(chain[-1]).hostname or "").lower() if len(chain) > 1 else host
        internal = bool(res.stopped) and "private or internal" in res.stopped.lower()
        if internal and len(chain) > 1:
            ev.append(Evidence("Short link points to an internal address", "The redirect leads to a private or internal network address. PhishLens refused to follow it; legitimate public links never do this.", 40, "link"))
        elif len(chain) > 1 and final_host == host and "spam" in chain[-1].lower():
            ev.append(Evidence("Shortener has blocked this link", f"{host} itself redirects to a spam/abuse warning page: the link was reported as malicious.", 40, "link"))
        elif len(chain) > 1 and final_host != host:
            final = score_url(chain[-1], live=True, _depth=1)
            info["final_url"] = chain[-1]
            info["final_result"] = {k: final[k] for k in ("verdict", "risk_score", "evidence")}
            w = 0  # set in score_url so the total follows the destination
            ev.append(Evidence("Short link expanded", f"It really leads to {chain[-1]} after {len(chain) - 1} redirect(s). That destination scored {final['risk_score']}/100 ({final['verdict']}).", w, "link"))
        else:
            ev.append(Evidence("Short link could not be expanded", "The real destination is hidden. Treat it with caution.", 5, "link"))
        return
    # 2. Domain registration age (RDAP)
    if trusted:
        return
    age = domain_age(reg)
    info["domain_age"] = age
    if age["status"] == "ok":
        d = age["age_days"]
        if d < 30:
            ev.append(Evidence("Newly registered domain", f"{reg} was registered only {d} day(s) ago ({age['created']}). Most phishing domains are used within weeks of registration.", 35, "age"))
        elif d < 180:
            ev.append(Evidence("Recently registered domain", f"{reg} was registered {d} days ago ({age['created']}).", 15, "age"))
        elif d > 3 * 365:
            ev.append(Evidence("Long-established domain", f"{reg} has existed since {age['created']} ({d // 365} years). Old domains are less likely to be throwaway phishing sites.", -15, "age"))
    elif age["status"] == "not_found":
        ev.append(Evidence("Domain not registered", f"No registration record exists for {reg}. The site may have been taken down, or the link is fake.", 10, "age"))


def intel_checks(ev: list[Evidence], info: dict) -> None:
    """Blocklists are high-precision: one listing alone makes a URL Malicious. Absence proves nothing (no bonus)."""
    results = intel.check(info["url"], info["host"])
    if not results:
        return
    info["threat_intel"] = [r.to_dict() for r in results]
    listed = [r for r in results if r.status == "listed"]
    susp = [r for r in results if r.status == "suspicious"]
    if listed:
        ev.append(Evidence("On a threat blocklist",
                           " ".join(f"{r.provider}: {r.detail}" for r in listed),
                           min(90, 70 + 10 * (len(listed) - 1)), "intel"))
    elif susp:
        ev.append(Evidence("Reported to threat intelligence",
                           " ".join(f"{r.provider}: {r.detail}" for r in susp),
                           min(30, 20 * len(susp)), "intel"))


def score_url(url: str, live: bool = False, _depth: int = 0) -> dict:
    """Score = sum of the evidence weights (clamped 0-100), so every point is explained."""
    url = url.strip()
    if url.lower().startswith("upi://"):
        return score_upi(url)
    ev, info = analyze_url(url)
    trusted = any(e.category == "trust" for e in ev)
    if live:
        live_checks(ev, info, trusted, _depth)
        if not trusted and info.get("host"):
            intel_checks(ev, info)
    prob = url_phish_probability(info.get("url", url))
    ml = None
    if prob is not None:
        ml = {"phishing_probability": round(prob, 3)}
        if info.get("host") in SHORTENERS or info.get("registered_domain") in SHORTENERS:
            ml = None  # the hostname is the shortener, which says nothing about the destination
        elif trusted:
            ev.append(Evidence("ML model not used", f"The classifier rated the name {prob:.0%} phishing-like, but the domain is verified/well-established, so that is ignored.", 0, "ml"))
        elif prob >= 0.5:
            ev.append(Evidence("ML model flags this URL", f"Our hostname classifier (trained on 219k labelled sites) rates it {prob:.0%} phishing-like.", ml_weight(prob), "ml"))
        else:
            ev.append(Evidence("ML model: name looks normal", f"Our hostname classifier rates it only {prob:.0%} phishing-like.", ml_weight(prob), "ml"))
    if "final_result" in info:
        # once we know the real destination, the short link is exactly as risky as where it goes (+5 for hiding it)
        exp = next(e for e in ev if e.label == "Short link expanded")
        exp.weight = (info["final_result"]["risk_score"] + 5) - sum(e.weight for e in ev if e is not exp)
        if info["final_result"]["verdict"] == "Safe":
            ev.append(Evidence("Destination is verified", f"The real destination ({info['final_url']}) is an official or well-established site.", 0, "trust"))
    score = clamp(sum(e.weight for e in ev))
    signals = [e for e in ev if e.weight > 0 and e.category != "ml"]
    inconclusive = (not signals and not trusted and prob is not None and 0.4 <= prob < 0.6)
    return _finish("url", url, ev, score, {"details": info, "ml": ml}, inconclusive)

def score_upi(uri: str) -> dict:
    ev, info = analyze_upi(uri)
    score = clamp(sum(e.weight for e in ev))
    return _finish("upi", uri, ev, score, {"details": info, "ml": None})


def _message_evidence(text: str, live: bool, extra_urls: list[str] = (), max_urls: int = 3):
    ev, info = analyze_message(text)
    msg_score = sum(e.weight for e in ev)
    urls = list(dict.fromkeys([*extra_urls, *info["urls"]]))[:max_urls]
    url_results = [score_url(u, live=live) for u in urls]
    if url_results:
        worst_r = max(url_results, key=lambda r: r["risk_score"])
        if worst_r["risk_score"] >= 30:
            # a dangerous link counts fully on its own, and adds 60% on top of scam language
            w = round(worst_r["risk_score"] * (1.0 if msg_score <= 0 else 0.6))
            ev.append(Evidence("Suspicious link inside message",
                               f"{worst_r['input']} scored {worst_r['risk_score']}/100 ({worst_r['verdict']}) on its own.",
                               w, "link", info["url_spans"][:3]))
    return ev, info, url_results


def _highlights(ev: list[Evidence]) -> list[dict]:
    out = [{"start": s[0], "end": s[1], "label": e.label} for e in ev for s in e.spans]
    return sorted(out, key=lambda h: h["start"])


def score_message(text: str, live: bool = False) -> dict:
    ev, info, url_results = _message_evidence(text, live)
    score = clamp(sum(e.weight for e in ev))
    inconclusive = len(text.split()) < 4 and not ev
    return _finish("message", text, ev, score,
                   {"details": {k: v for k, v in info.items() if k != "url_spans"},
                    "highlights": _highlights(ev), "links": url_results, "ml": None}, inconclusive)


def score_email(raw: bytes, live: bool = False) -> dict:
    """Header/auth/attachment evidence + the same message rules on the body + every link scored."""
    header_ev, details, body, links = parse_email(raw)
    ev, info, url_results = _message_evidence(body, live, extra_urls=links, max_urls=5)
    ev = header_ev + ev
    score = clamp(sum(e.weight for e in ev))
    details["body_urls"] = info["urls"][:20]
    details["phones"], details["upi_ids"] = info["phones"], info["upi_ids"]
    return _finish("email", body, ev, score,
                   {"details": details, "highlights": _highlights(ev), "links": url_results, "ml": None},
                   inconclusive=not body and not ev)
